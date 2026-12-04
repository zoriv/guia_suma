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

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;
import android.util.SparseArray;
import android.widget.TextView;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import de.syss.MifareClassicTool.Common;
import de.syss.MifareClassicTool.MCReader;
import de.syss.MifareClassicTool.R;

/**
 * Zoriv (2026-12-04): the single Zoriv screen for SUMA / Metrovalencia cards.
 * It uses the <b>same proven reader as "Read tag"</b>: it opens the
 * {@link KeyMapCreator} (which reliably detects the card and maps the keys on
 * this device), then reads the card and shows:
 * <ul>
 *   <li>the total number of trip records on the card,</li>
 *   <li>a best-effort zone (A / AB / B / C / D / ABCD), and</li>
 *   <li>the raw SUMA data blocks, so the zone and remaining trips can be
 *       checked and mapped from real cards.</li>
 * </ul>
 * <p>
 * The automatic "tap to read" approach did not receive the tag on some
 * devices (the screen stayed on "waiting"), so this screen reuses the key-map
 * flow that "Read tag" uses, which does read reliably.
 * <p>
 * How the trip count works: SUMA stores each trip/validation as a 16-byte
 * record in the transit data sectors. Those records share a fixed signature —
 * bytes 1–2 are {@code 98 9e} and byte 13 is {@code 08} — which empty blocks,
 * filler ({@code FF}) blocks and sector trailers never match.
 * @author Zoriv
 */
public class ZorivTotalTrips extends AppCompatActivity {

    private static final String LOG_TAG = ZorivTotalTrips.class.getSimpleName();

    private final static int KEY_MAP_CREATOR = 1;

    /**
     * Title / profile signature of a zone AB card (sector 3, first block). On
     * the user's real AB card and on the sample dump this block is identical,
     * so it is used to recognise that profile. Other profiles are reported as
     * not identified until a real card of that zone is added.
     */
    private static final String AB_TITLE = "C1F40060FF2D00000060FCDFBB050008";

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private TextView mStatus;
    private TextView mTotal;
    private TextView mZone;
    private TextView mRaw;

    /**
     * Show the waiting UI and start the {@link KeyMapCreator}, exactly as
     * {@link ReadTag} does.
     */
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

        Intent intent = new Intent(this, KeyMapCreator.class);
        intent.putExtra(KeyMapCreator.EXTRA_KEYS_DIR,
                Common.getFile(Common.KEYS_DIR).getAbsolutePath());
        intent.putExtra(KeyMapCreator.EXTRA_BUTTON_TEXT,
                getString(R.string.action_create_key_map_and_read));
        startActivityForResult(intent, KEY_MAP_CREATOR);
    }

    /**
     * When the key map was created successfully, read the card.
     */
    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == KEY_MAP_CREATOR) {
            if (resultCode != Activity.RESULT_OK) {
                finish();
                return;
            }
            readCard();
        }
    }

    /**
     * Read the card with the key map that {@link KeyMapCreator} just built and
     * work out the trip count, the zone fingerprint and the raw SUMA data.
     */
    private void readCard() {
        final MCReader reader = Common.checkForTagAndCreateReader(this);
        if (reader == null) {
            return;
        }
        mStatus.setText(R.string.zoriv_total_reading);
        new Thread(() -> {
            try {
                SparseArray<byte[][]> keyMap = Common.getKeyMap();
                SparseArray<String[]> rawDump =
                        reader.readAsMuchAsPossible(keyMap);
                reader.close();
                if (rawDump == null || rawDump.size() == 0) {
                    fail();
                    return;
                }
                final int remaining = remainingTrips(rawDump);
                final int registered = countTripRecords(rawDump);
                final String raw = buildRawReport(rawDump);
                mHandler.post(() -> {
                    mTotal.setText(remaining >= 0
                            ? String.valueOf(remaining) : "—");
                    mZone.setText(getString(R.string.zoriv_total_zone,
                            zoneLabel(rawDump)));
                    mRaw.setText(raw);
                    mStatus.setText(getString(
                            R.string.zoriv_total_done_count, registered));
                });
            } catch (Exception e) {
                Log.e(LOG_TAG, "Reading card failed", e);
                fail();
            }
        }).start();
    }

    /**
     * Best-effort zone label. It compares the card's title block (sector 3,
     * first block) against known profiles. Only zone AB is known so far (from a
     * real card), so any other profile is reported as not identified rather
     * than guessed.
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
     * Count the SUMA trip records across every sector that could be read.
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
     * Read the number of remaining trips from the SUMA contract.
     * <p>
     * It lives in sector 1, in the contract block (the 2nd block of the sector,
     * which is mirrored in the 3rd), at byte index 4. Confirmed on two real
     * cards: a card with 9 trips left reads {@code 09} there, the sample card
     * reads {@code 01}. For example the block
     * {@code 01 00 00 00 09 6C 1B 80 …} means 9 trips remaining.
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
            // byte index 4 = hex characters 8–9.
            return Integer.parseInt(contract.substring(8, 10), 16);
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * Build a readable hex report of every sector that holds non-empty data,
     * so the zone and remaining trips can be checked against a real card.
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
     * Report a failed read on the UI thread.
     */
    private void fail() {
        mHandler.post(() -> {
            mTotal.setText("—");
            mZone.setText("");
            mRaw.setText("");
            mStatus.setText(R.string.zoriv_total_failed);
            Toast.makeText(this, R.string.zoriv_total_failed,
                    Toast.LENGTH_LONG).show();
        });
    }
}
