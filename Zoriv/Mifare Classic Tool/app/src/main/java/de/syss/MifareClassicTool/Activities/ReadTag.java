/*
 * Copyright 2013 Gerhard Klostermeier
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
import android.util.SparseArray;
import android.widget.Toast;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import java.util.ArrayList;
import java.util.Collections;

import de.syss.MifareClassicTool.Common;
import de.syss.MifareClassicTool.MCReader;
import de.syss.MifareClassicTool.R;


/**
 * Create a key map with the {@link KeyMapCreator} and then
 * read the tag.
 * @author Gerhard Klostermeier
 */
public class ReadTag extends AppCompatActivity {

    private final static int KEY_MAP_CREATOR = 1;

    private final Handler mHandler = new Handler(Looper.getMainLooper());
    private SparseArray<String[]> mRawDump;

    /**
     * Show the {@link KeyMapCreator}.
     */
    @Override
    public void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_read_tag);

        Intent intent = new Intent(this, KeyMapCreator.class);
        intent.putExtra(KeyMapCreator.EXTRA_KEYS_DIR,
                Common.getFile(Common.KEYS_DIR).getAbsolutePath());
        intent.putExtra(KeyMapCreator.EXTRA_BUTTON_TEXT,
                getString(R.string.action_create_key_map_and_read));
        startActivityForResult(intent, KEY_MAP_CREATOR);
    }

    /**
     * Checks the result code of the key mapping process. If the process
     * was successful the {@link #readTag()}
     * method will be called.
     */
    @Override
    public void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == KEY_MAP_CREATOR) {
            if (resultCode != Activity.RESULT_OK) {
                // Error.
                if (resultCode == 4) {
                    // Error. Path from the calling intend was null.
                    // (This is really strange and should not occur.)
                    Toast.makeText(this, R.string.info_strange_error,
                        Toast.LENGTH_LONG).show();
                }
                finish();
                return;
            } else {
                // Read Tag.
                readTag();
            }
        }
    }

    /**
     * Triggered by {@link #onActivityResult(int, int, Intent)}
     * this method starts a worker thread that first reads the tag and then
     * calls {@link #createTagDump(SparseArray)}.
     */
    private void readTag() {
        final MCReader reader = Common.checkForTagAndCreateReader(this);
        if (reader == null) {
            return;
        }
        new Thread(() -> {
            // Get key map from glob. variable.
            mRawDump = reader.readAsMuchAsPossible(
                    Common.getKeyMap());

            reader.close();

            mHandler.post(() -> createTagDump(mRawDump));
        }).start();
    }

    /**
     * Create a tag dump in a format the {@link DumpEditor}
     * can read (format: headers (sectors) marked with "+", errors
     * marked with "*"), and then start the dump editor with this dump.
     * @param rawDump A tag dump like {@link MCReader#readAsMuchAsPossible()}
     * returns.
     * @see DumpEditor#EXTRA_DUMP
     * @see DumpEditor
     */
    private void createTagDump(SparseArray<String[]> rawDump) {
        if (rawDump == null) {
            Toast.makeText(this, R.string.info_tag_removed_while_reading,
                    Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        if (rawDump.size() == 0) {
            // Error, keys from key map are not valid for reading.
            Toast.makeText(this, R.string.info_none_key_valid_for_reading,
                    Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        // Zoriv (2026-12-03): instead of opening the full dump straight away,
        // list the card's sectors and their type and let the user read just one
        // sector, or open the whole dump as before with "Ver todo".
        showSectorPicker(rawDump);
    }

    /**
     * Zoriv (2026-12-03): show a dialog listing every sector in the mapped
     * range together with its type (data / empty / no key / partial). Tapping a
     * sector opens only that sector in the {@link DumpEditor}; the neutral
     * button opens the whole dump, which is the original Read Tag behaviour.
     * @param rawDump A tag dump like {@link MCReader#readAsMuchAsPossible()}
     * returns.
     */
    private void showSectorPicker(final SparseArray<String[]> rawDump) {
        final ArrayList<Integer> sectors = new ArrayList<>();
        final ArrayList<String> labels = new ArrayList<>();
        for (int i = Common.getKeyMapRangeFrom();
                i <= Common.getKeyMapRangeTo(); i++) {
            sectors.add(i);
            labels.add(getString(R.string.read_sector_item,
                    i, sectorTypeLabel(rawDump.get(i))));
        }
        new AlertDialog.Builder(this)
                .setTitle(R.string.read_sector_dialog_title)
                .setItems(labels.toArray(new String[0]),
                        (dialog, which) ->
                                openInEditor(rawDump, sectors.get(which)))
                .setNeutralButton(R.string.read_sector_view_all,
                        (dialog, which) -> openInEditor(rawDump, -1))
                .setOnCancelListener(dialog -> finish())
                .show();
    }

    /**
     * Zoriv (2026-12-03): classify a sector by its blocks for the sector list.
     * @param blocks The sector's blocks, or null if no key was found.
     * @return A short, human-readable type label.
     */
    private String sectorTypeLabel(String[] blocks) {
        if (blocks == null) {
            return getString(R.string.read_sector_type_nokey);
        }
        boolean hasData = false;
        // Every block but the last one (the sector trailer) is a data block.
        for (int b = 0; b < blocks.length - 1; b++) {
            String block = blocks[b];
            if (block == null) {
                continue;
            }
            if (block.indexOf('-') != -1) {
                // At least one data block of this sector could not be read.
                return getString(R.string.read_sector_type_partial);
            }
            if (!block.matches("0{32}")) {
                hasData = true;
            }
        }
        return hasData
                ? getString(R.string.read_sector_type_data)
                : getString(R.string.read_sector_type_empty);
    }

    /**
     * Zoriv (2026-12-03): build a dump in the {@link DumpEditor} format and open
     * it. With {@code onlySector == -1} the whole mapped range is included
     * (original behaviour); otherwise only that single sector is included.
     * @param rawDump A tag dump like {@link MCReader#readAsMuchAsPossible()}
     * returns.
     * @param onlySector The sector to show, or -1 for the whole dump.
     */
    private void openInEditor(SparseArray<String[]> rawDump, int onlySector) {
        ArrayList<String> tmpDump = new ArrayList<>();
        for (int i = Common.getKeyMapRangeFrom();
                i <= Common.getKeyMapRangeTo(); i++) {
            if (onlySector != -1 && i != onlySector) {
                continue;
            }
            String[] val = rawDump.get(i);
            // Mark headers (sectors) with "+".
            tmpDump.add("+Sector: " + i);
            if (val != null) {
                Collections.addAll(tmpDump, val);
            } else {
                // Mark sector as not readable ("*").
                tmpDump.add("*No keys found or dead sector");
            }
        }
        // Show Dump Editor Activity.
        Intent intent = new Intent(this, DumpEditor.class);
        intent.putExtra(DumpEditor.EXTRA_DUMP, tmpDump.toArray(new String[0]));
        startActivity(intent);
        finish();
    }
}
