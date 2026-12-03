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
import java.util.Arrays;

import de.syss.MifareClassicTool.Common;
import de.syss.MifareClassicTool.MCReader;
import de.syss.MifareClassicTool.R;

/**
 * Zoriv (2026-12-03): a dedicated "Número total" screen. While it is open, any
 * MIFARE Classic SUMA card held to the device is read with every key file in
 * the keys directory and the total number of trip records on the card is
 * counted and shown. The screen stays open so several cards can be checked one
 * after another.
 * <p>
 * How the count works: SUMA stores each trip/validation as a 16-byte record in
 * the transit data sectors. Those records share a fixed signature — bytes 1–2
 * are {@code 98 9e} and byte 13 is {@code 08} — which empty blocks, filler
 * ({@code FF}) blocks and sector trailers never match. The screen reads as much
 * of the card as the keys allow and counts every block that matches that
 * signature, which is the total number of trips recorded on the card.
 * <p>
 * This is a new, self-contained section; it does not change the existing Read
 * Tag or Auto read flows, or any setting.
 * @author Zoriv
 */
public class ZorivTotalTrips extends BasicActivity {

    private static final String LOG_TAG = ZorivTotalTrips.class.getSimpleName();

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private TextView mStatus;
    private TextView mTotal;
    private boolean mBusy = false;

    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_zoriv_total_trips);
        mStatus = findViewById(R.id.textViewZorivTotalStatus);
        mTotal = findViewById(R.id.textViewZorivTotalValue);
        mStatus.setText(R.string.zoriv_total_waiting);
        mTotal.setText("—");
    }

    /**
     * A tag was delivered to this screen. If it is a MIFARE Classic tag, read
     * it and count the trip records; otherwise fall back to the base behaviour
     * (tag info tool).
     */
    @Override
    public void onNewIntent(Intent intent) {
        int typeCheck = Common.treatAsNewTag(intent, this);
        if (typeCheck == -1 || typeCheck == -2) {
            // Device or tag does not support MIFARE Classic.
            Intent i = new Intent(this, TagInfoTool.class);
            startActivity(i);
            return;
        }
        if (mBusy) {
            // Still reading the previous tag.
            return;
        }
        countTrips();
    }

    /**
     * Read the current tag with every key file present and count the SUMA trip
     * records. Runs off the UI thread; UI updates are posted back to the main
     * thread.
     */
    private void countTrips() {
        final MCReader reader = Common.checkForTagAndCreateReader(this);
        if (reader == null) {
            return;
        }
        mBusy = true;
        mStatus.setText(R.string.zoriv_total_reading);
        new Thread(() -> {
            try {
                File keysDir = Common.getFile(Common.KEYS_DIR);
                File[] keyFiles = keysDir.listFiles();
                if (keyFiles == null || keyFiles.length == 0) {
                    fail(reader);
                    return;
                }
                Arrays.sort(keyFiles);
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
                mHandler.post(() -> {
                    mBusy = false;
                    mTotal.setText(String.valueOf(trips));
                    mStatus.setText(R.string.zoriv_total_done);
                });
            } catch (Exception e) {
                Log.e(LOG_TAG, "Counting trips failed", e);
                fail(reader);
            }
        }).start();
    }

    /**
     * Count the SUMA trip records across every sector that could be read.
     * A block counts as a trip record when it carries the SUMA transit
     * signature (bytes 1–2 are {@code 98 9e} and byte 13 is {@code 08}).
     * Sector trailers, empty blocks and {@code FF} filler never match.
     * @param rawDump Sectors read from the card, keyed by sector index.
     * @return The number of trip records found.
     */
    private int countTripRecords(SparseArray<byte[][]> rawDump) {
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
        // Reader marks unreadable blocks with '-'.
        if (block.indexOf('-') != -1) {
            return false;
        }
        String b = block.toUpperCase();
        // byte 1 = chars 2-3, byte 2 = chars 4-5, byte 13 = chars 26-27.
        return b.regionMatches(2, "989E", 0, 4)
                && b.regionMatches(26, "08", 0, 2);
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
            mStatus.setText(R.string.zoriv_total_failed);
        });
    }
}
