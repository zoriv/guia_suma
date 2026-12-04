/*
 * Copyright 2026 Zoriv (fork of MIFARE Classic Tool by Gerhard Klostermeier)
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

package de.syss.MifareClassicTool.Activities;

import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.SparseArray;
import android.widget.TextView;

import java.io.File;
import java.util.HashSet;
import java.util.Set;

import de.syss.MifareClassicTool.Common;
import de.syss.MifareClassicTool.MCReader;
import de.syss.MifareClassicTool.R;

/**
 * Zoriv (2026-12-03): the single Zoriv screen for SUMA / Metrovalencia cards.
 * While it is open, any MIFARE Classic card held to the device is read
 * automatically and the screen updates with:
 * <ul>
 *   <li>the total number of trip records on the card,</li>
 *   <li>a best-effort zone (A / AB / B / C / D / ABCD), and</li>
 *   <li>the raw SUMA data blocks, so the zone and title can be checked.</li>
 * </ul>
 * <p>
 * The read is fast and automatic because it uses <b>only</b> the bundled
 * {@code suma.keys} file (about 20 keys), not every key file in the keys
 * directory. Loading the big {@code extended-std.keys} file (thousands of keys)
 * is what made earlier versions appear to hang on "reading"; using just the
 * SUMA keys authenticates a SUMA card in a fraction of a second.
 * <p>
 * How the trip count works: SUMA stores each trip/validation as a 16-byte
 * record in the transit data sectors. Those records share a fixed signature —
 * bytes 1–2 are {@code 98 9e} and byte 13 is {@code 08} — which empty blocks,
 * filler ({@code FF}) blocks and sector trailers never match. The screen counts
 * every readable block that matches it.
 * <p>
 * Zone detection is experimental: it is keyed on the set of non-default SUMA
 * keys that authenticate the card. Only the "all zones" fingerprint is known so
 * far; any other card is reported as "sin identificar" and its raw SUMA blocks
 * are shown, so more zones can be mapped from real cards instead of guessed.
 * @author Zoriv
 */
public class ZorivTotalTrips extends BasicActivity {

    private static final String LOG_TAG = ZorivTotalTrips.class.getSimpleName();

    /** Name of the bundled SUMA key file inside the keys directory. */
    private static final String SUMA_KEY_FILE = "suma.keys";

    /**
     * MIFARE keys that are not card-specific (factory / common defaults). They
     * are ignored when building the SUMA key fingerprint for a card.
     */
    private static final Set<String> DEFAULT_KEYS = new HashSet<>(java.util.Arrays.asList(
            "FFFFFFFFFFFF", "000000000000", "A0A1A2A3A4A5", "A1A2A3A4A5A6",
            "B0B1B2B3B4B5", "C0C1C2C3C4C5", "D3F7D3F7D3F7", "AABBCCDDEEFF"));

    /**
     * Non-default SUMA key fingerprint of a card valid for every zone
     * (A·B·C·D). Taken from the sample dump confirmed to be an "all zones"
     * card. This is the only zone fingerprint known so far.
     */
    private static final Set<String> ALL_ZONES_KEYS = new HashSet<>(java.util.Arrays.asList(
            "A8844B0BCA06", "CB5ED0E57B08", "749934CC8ED3", "AE381EA0811B",
            "40454EE64229", "66A4932816D3", "B54D99618ADC", "08D6A7765640",
            "3E0557273982", "86CCAAE576A2", "68C867397AD5", "4427385D72AB",
            "9B2C3E00B561", "120A7837BB5D", "B19A0664ECA6", "B456E1951216",
            "E87E3554727E", "8D96A0BA7234"));

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private TextView mStatus;
    private TextView mTotal;
    private TextView mZone;
    private TextView mRaw;
    private boolean mBusy = false;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_zoriv_total_trips);
        mStatus = findViewById(R.id.textViewZorivTotalStatus);
        mTotal = findViewById(R.id.textViewZorivTotalValue);
        mZone = findViewById(R.id.textViewZorivTotalZone);
        mRaw = findViewById(R.id.textViewZorivTotalRaw);
        mStatus.setText(R.string.zoriv_total_waiting);
        mTotal.setText("—");
        mZone.setText("");
        mRaw.setText("");
    }

    /**
     * A tag was delivered to this screen. If it is a MIFARE Classic tag, read
     * it automatically; otherwise fall back to the base behaviour (tag info).
     */
    @Override
    public void onNewIntent(Intent intent) {
        int typeCheck = Common.treatAsNewTag(intent, this);
        if (typeCheck == -1 || typeCheck == -2) {
            // Device or tag does not support MIFARE Classic.
            startActivity(new Intent(this, TagInfoTool.class));
            return;
        }
        if (mBusy) {
            // Still reading the previous tag.
            return;
        }
        readCard();
    }

    /**
     * Read the card using only the bundled SUMA keys and update the screen.
     * Runs off the UI thread; UI updates are posted back to the main thread.
     */
    private void readCard() {
        final MCReader reader = Common.checkForTagAndCreateReader(this);
        if (reader == null) {
            return;
        }
        mBusy = true;
        mStatus.setText(R.string.zoriv_total_reading);
        new Thread(() -> {
            try {
                File[] keyFiles = sumaKeyFiles();
                if (keyFiles == null) {
                    fail(reader);
                    return;
                }
                if (reader.setKeyFile(keyFiles, this) < 1) {
                    fail(reader);
                    return;
                }
                int lastSector = reader.getSectorCount() - 1;
                reader.setMappingRange(0, lastSector);
                int status = -1;
                while (status < lastSector) {
                    status = reader.buildNextKeyMapPart();
                    if (status == -1) {
                        break;
                    }
                }
                SparseArray<byte[][]> keyMap = reader.getKeyMap();
                if (keyMap == null || keyMap.size() == 0) {
                    fail(reader);
                    return;
                }
                SparseArray<String[]> rawDump =
                        reader.readAsMuchAsPossible(keyMap);
                reader.close();
                if (rawDump == null || rawDump.size() == 0) {
                    fail(null);
                    return;
                }
                final int trips = countTripRecords(rawDump);
                final String zone = detectZone(sumaKeyFingerprint(keyMap));
                final String raw = buildRawReport(rawDump);
                mHandler.post(() -> {
                    mBusy = false;
                    mTotal.setText(String.valueOf(trips));
                    mZone.setText(getString(R.string.zoriv_total_zone, zone));
                    mRaw.setText(raw);
                    mStatus.setText(R.string.zoriv_total_done);
                });
            } catch (Exception e) {
                Log.e(LOG_TAG, "Reading card failed", e);
                fail(reader);
            }
        }).start();
    }

    /**
     * The key files to read with: only {@code suma.keys} when it is present
     * (fast), otherwise every key file in the keys directory as a fallback.
     * @return The key files, or null if there are none.
     */
    private File[] sumaKeyFiles() {
        File keysDir = Common.getFile(Common.KEYS_DIR);
        File suma = new File(keysDir, SUMA_KEY_FILE);
        if (suma.exists()) {
            return new File[]{suma};
        }
        File[] all = keysDir.listFiles();
        if (all == null || all.length == 0) {
            return null;
        }
        java.util.Arrays.sort(all);
        return all;
    }

    /**
     * Count the SUMA trip records across every sector that could be read.
     * A block counts as a trip record when it carries the SUMA transit
     * signature (bytes 1–2 are {@code 98 9e} and byte 13 is {@code 08}).
     * @param rawDump Sectors read from the card, keyed by sector index.
     * @return The number of trip records found.
     */
    private int countTripRecords(SparseArray<String[]> rawDump) {
        int trips = 0;
        for (int s = 0; s < rawDump.size(); s++) {
            String[] blocks = rawDump.valueAt(s);
            if (blocks == null) {
                continue;
            }
            for (String block : blocks) {
                if (isTripRecord(block)) {
                    trips++;
                }
            }
        }
        return trips;
    }

    /**
     * True when a 32-hex-character block carries the SUMA trip-record
     * signature: bytes 1–2 are {@code 98 9e} and byte 13 is {@code 08}.
     * @param block Block as a 32-character hex string, or null.
     * @return Whether the block is a SUMA trip record.
     */
    private boolean isTripRecord(String block) {
        if (block == null || block.length() != 32) {
            return false;
        }
        if (block.indexOf('-') != -1) {
            return false;
        }
        String b = block.toUpperCase();
        return b.regionMatches(2, "989E", 0, 4)
                && b.regionMatches(26, "08", 0, 2);
    }

    /**
     * Build the set of non-default keys (A and B) that authenticated the card.
     * @param keyMap The key map from the reader.
     * @return The set of non-default keys as upper-case hex strings.
     */
    private Set<String> sumaKeyFingerprint(SparseArray<byte[][]> keyMap) {
        Set<String> fingerprint = new HashSet<>();
        if (keyMap == null) {
            return fingerprint;
        }
        for (int i = 0; i < keyMap.size(); i++) {
            byte[][] keys = keyMap.valueAt(i);
            if (keys == null) {
                continue;
            }
            addKey(fingerprint, keys.length > 0 ? keys[0] : null);
            addKey(fingerprint, keys.length > 1 ? keys[1] : null);
        }
        return fingerprint;
    }

    /**
     * Add a key to the fingerprint set unless it is null or a default key.
     * @param set The fingerprint set.
     * @param key The key bytes, or null.
     */
    private void addKey(Set<String> set, byte[] key) {
        if (key == null) {
            return;
        }
        String hex = Common.bytes2Hex(key).toUpperCase();
        if (!DEFAULT_KEYS.contains(hex)) {
            set.add(hex);
        }
    }

    /**
     * Best-effort zone detection. Only the "all zones" fingerprint is known so
     * far, so any other card is reported as not identified.
     * @param fingerprint The card's SUMA key fingerprint.
     * @return A human-readable zone label.
     */
    private String detectZone(Set<String> fingerprint) {
        if (fingerprint.equals(ALL_ZONES_KEYS)) {
            return getString(R.string.zoriv_zone_all);
        }
        return getString(R.string.zoriv_zone_unknown, fingerprint.size());
    }

    /**
     * Build a readable hex report of every sector that holds non-empty data,
     * so the zone and title can be checked against a real card.
     * @param rawDump Sectors read from the card, keyed by sector index.
     * @return A multi-line report string.
     */
    private String buildRawReport(SparseArray<String[]> rawDump) {
        StringBuilder sb = new StringBuilder();
        for (int s = 0; s < rawDump.size(); s++) {
            int sector = rawDump.keyAt(s);
            String[] blocks = rawDump.valueAt(s);
            if (blocks == null || !hasData(blocks)) {
                continue;
            }
            sb.append("Sector ").append(sector).append('\n');
            for (int b = 0; b < blocks.length - 1; b++) {
                String block = blocks[b];
                if (block == null) {
                    continue;
                }
                sb.append("  ").append(spaceHex(block)).append('\n');
            }
        }
        return sb.toString().trim();
    }

    /**
     * True when at least one data block (not the sector trailer) is readable
     * and not all zeros.
     * @param blocks The sector's blocks.
     * @return Whether the sector holds data.
     */
    private boolean hasData(String[] blocks) {
        for (int b = 0; b < blocks.length - 1; b++) {
            String block = blocks[b];
            if (block == null || block.indexOf('-') != -1) {
                continue;
            }
            if (!block.matches("0{32}")) {
                return true;
            }
        }
        return false;
    }

    /**
     * Group a 32-character hex block into byte pairs separated by spaces.
     * @param block The hex block.
     * @return The spaced hex string.
     */
    private String spaceHex(String block) {
        StringBuilder sb = new StringBuilder();
        String b = block.toUpperCase();
        for (int i = 0; i < b.length(); i += 2) {
            if (i > 0) {
                sb.append(' ');
            }
            sb.append(b, i, Math.min(i + 2, b.length()));
        }
        return sb.toString();
    }

    /**
     * Report a failed read on the UI thread and get ready for the next tag.
     * @param reader Reader to close, or null if already closed.
     */
    private void fail(MCReader reader) {
        if (reader != null) {
            reader.close();
        }
        mHandler.post(() -> {
            mBusy = false;
            mTotal.setText("—");
            mZone.setText("");
            mRaw.setText("");
            mStatus.setText(R.string.zoriv_total_failed);
        });
    }
}
