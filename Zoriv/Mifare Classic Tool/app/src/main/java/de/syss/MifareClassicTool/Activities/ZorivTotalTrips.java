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
import android.nfc.NfcAdapter;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.SparseArray;
import android.widget.TextView;

import java.io.File;

import de.syss.MifareClassicTool.Common;
import de.syss.MifareClassicTool.MCReader;
import de.syss.MifareClassicTool.R;

/**
 * Zoriv (2026-12-04): the single Zoriv screen for SUMA / Metrovalencia cards.
 * While it is open, a card held to the device is read <b>automatically</b>
 * (no key-map screen) and the screen updates with:
 * <ul>
 *   <li>the number of remaining trips,</li>
 *   <li>the zone (AB recognised; other profiles reported as not identified),
 *       and</li>
 *   <li>the raw SUMA data blocks, to check / map more zones.</li>
 * </ul>
 * <p>
 * The read is fast because it uses <b>only</b> the bundled {@code suma.keys}
 * file. The tag is handled both in {@link #onNewIntent(Intent)} (foreground
 * dispatch reusing this instance) and in {@link #onCreate(Bundle)} (in case the
 * system delivers the tag by recreating the activity), and the activity is
 * {@code singleTop}, so holding a card always triggers a read instead of
 * resetting the screen to "waiting".
 * <p>
 * Remaining trips: sector 1, contract block (2nd data block, mirrored in the
 * 3rd), byte index 4. Confirmed on real cards (a 9-trip card reads {@code 09}).
 * Zone AB is recognised by the title block (sector 3, first block).
 * @author Zoriv
 */
public class ZorivTotalTrips extends BasicActivity {

    private static final String LOG_TAG = ZorivTotalTrips.class.getSimpleName();

    /**
     * Title / profile signature of a zone AB card (sector 3, first block).
     * Other profiles are reported as not identified until a real card of that
     * zone is added.
     */
    private static final String AB_TITLE = "C1F40060FF2D00000060FCDFBB050008";

    /** Name of the bundled SUMA key file inside the keys directory. */
    private static final String SUMA_KEY_FILE = "suma.keys";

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
        // In case the system delivered the tag by (re)creating this activity.
        handleTagIntent(getIntent());
    }

    /**
     * Foreground dispatch delivers the tag here when this instance is reused.
     */
    @Override
    public void onNewIntent(Intent intent) {
        setIntent(intent);
        handleTagIntent(intent);
    }

    /**
     * If the intent carries an NFC tag, read it automatically.
     * @param intent The intent to inspect.
     */
    private void handleTagIntent(Intent intent) {
        if (intent == null || !intent.hasExtra(NfcAdapter.EXTRA_TAG)) {
            return;
        }
        int typeCheck = Common.treatAsNewTag(intent, this);
        if (typeCheck == -1 || typeCheck == -2) {
            startActivity(new Intent(this, TagInfoTool.class));
            return;
        }
        if (!mBusy) {
            readCard();
        }
    }

    /**
     * Read the card using only the bundled SUMA keys and update the screen.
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
                if (keyFiles == null || reader.setKeyFile(keyFiles, this) < 1) {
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
                final int remaining = remainingTrips(rawDump);
                final int registered = countTripRecords(rawDump);
                final String zone = zoneLabel(rawDump);
                final String raw = buildRawReport(rawDump);
                mHandler.post(() -> {
                    mBusy = false;
                    mTotal.setText(remaining >= 0
                            ? String.valueOf(remaining) : "—");
                    mZone.setText(getString(R.string.zoriv_total_zone, zone));
                    mRaw.setText(raw);
                    mStatus.setText(getString(
                            R.string.zoriv_total_done_count, registered));
                });
            } catch (Exception e) {
                Log.e(LOG_TAG, "Reading card failed", e);
                fail(reader);
            }
        }).start();
    }

    /**
     * The key files to read with: only {@code suma.keys} when present (fast),
     * otherwise every key file in the keys directory as a fallback.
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
     * Read the number of remaining trips: sector 1, contract block (2nd data
     * block), byte index 4.
     * @param rawDump Sectors read from the card, keyed by sector index.
     * @return The remaining trips, or -1 if sector 1 could not be read.
     */
    private int remainingTrips(SparseArray<String[]> rawDump) {
        String[] sector1 = rawDump.get(1);
        if (sector1 == null || sector1.length < 2) {
            return -1;
        }
        String contract = sector1[1];
        if (contract == null || contract.length() != 32
                || contract.indexOf('-') != -1) {
            return -1;
        }
        try {
            return Integer.parseInt(contract.substring(8, 10), 16);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Best-effort zone label from the title block (sector 3, first block).
     * @param rawDump Sectors read from the card, keyed by sector index.
     * @return A human-readable zone label.
     */
    private String zoneLabel(SparseArray<String[]> rawDump) {
        String[] sector3 = rawDump.get(3);
        if (sector3 != null && sector3.length > 0 && sector3[0] != null) {
            String title = sector3[0].toUpperCase();
            if (title.equals(AB_TITLE)) {
                return getString(R.string.zoriv_zone_ab);
            }
        }
        return getString(R.string.zoriv_zone_pending);
    }

    /**
     * Count the SUMA trip records (signature: bytes 1–2 {@code 98 9e}, byte 13
     * {@code 08}) across every sector that could be read.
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
     * Build a readable hex report of every sector that holds non-empty data.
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
