/*
 * Copyright (C) 2026 tidewell
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * HyperStuff loader features:
 *   - SQLite triggers for app.db (DRM type fix: appDrmType 1->5)
 *   - kstuff-lite blocking (prevent kstuff from running alongside HyperStuff)
 *   - kstuff identity spoofing (process name set to match kstuff expectations)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ps5/kernel.h>

#include "include/util.h"
#include "include/kdlsym.h"
#include "include/hyperstuff.h"
#include "offsets/offsets.h"
#include "loader.h"
#include "lib/sqlite3.h"

int sceKernelSetProcessName(const char *name);

/* ================================================================
 * SQLite triggers  -  patch app.db DRM type
 * ================================================================ */

static int apply_sqlite_triggers(void)
{
    const char *db_path = "/system_data/priv/mms/app.db";
    sqlite3 *db;
    sqlite3_stmt *stmt;
    const char *tail;
    char sql[512];

    if (access(db_path, R_OK | W_OK) != 0) {
        printf("[+] SQLite triggers: app.db not accessible\n");
        return 0;
    }

    if (sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK) {
        printf("[!] SQLite triggers: failed to open app.db\n");
        return -1;
    }

    if (sqlite3_prepare_v2(db,
            "SELECT tbl_name FROM sqlite_master WHERE type='table';",
            -1, &stmt, &tail) != SQLITE_OK) {
        printf("[!] SQLite triggers: failed to query tables\n");
        sqlite3_close(db);
        return -1;
    }

    char tables[64][64];
    int table_count = 0;

    while (sqlite3_step(stmt) == SQLITE_ROW && table_count < 64) {
        const unsigned char *name = sqlite3_column_text(stmt, 0);
        if (!name) continue;
        if (strncmp((const char *)name, "tbl_iconinfo_", 13) != 0)
            continue;
        snprintf(tables[table_count], sizeof(tables[0]), "%s", (const char *)name);
        table_count++;
    }
    sqlite3_finalize(stmt);

    for (int i = 0; i < table_count; i++) {
        snprintf(sql, sizeof(sql),
            "CREATE TRIGGER IF NOT EXISTS trig_update_drm_%s "
            "AFTER UPDATE OF appDrmType ON %s "
            "WHEN new.appDrmType = 1 "
            "BEGIN UPDATE %s SET appDrmType = 5 "
            "WHERE titleId = old.titleId; END;",
            tables[i], tables[i], tables[i]);
        sqlite3_exec(db, sql, NULL, NULL, NULL);

        snprintf(sql, sizeof(sql),
            "CREATE TRIGGER IF NOT EXISTS trig_insert_drm_%s "
            "AFTER INSERT ON %s "
            "WHEN new.appDrmType = 1 "
            "BEGIN UPDATE %s SET appDrmType = 5 "
            "WHERE titleId = new.titleId; END;",
            tables[i], tables[i], tables[i]);
        sqlite3_exec(db, sql, NULL, NULL, NULL);

        snprintf(sql, sizeof(sql),
            "UPDATE %s SET appDrmType=5 WHERE appDrmType=1;",
            tables[i]);
        sqlite3_exec(db, sql, NULL, NULL, NULL);
    }

    sqlite3_close(db);
    printf("[+] SQLite triggers: %d tables patched\n", table_count);
    return 0;
}

/* ================================================================
 * kstuff-lite blocking
 * ================================================================ */

static int block_kstuff_lite(void)
{
    uint64_t cave = kdlsym_data_cave();
    uint64_t sentinel_addr = cave + 0x4F00;
    uint64_t sentinel = 0x4859504552535446ULL; /* "HYPRSTUF" */

    kwrite64(sentinel_addr, sentinel);

    printf("[+] kstuff-lite blocking: sentinel written\n");
    return 0;
}

/* ================================================================
 * kstuff identity spoofing
 * ================================================================ */

static int spoof_kstuff_identity(void)
{
    sceKernelSetProcessName("kstuff.elf");
    printf("[+] Process name set to kstuff.elf\n");
    return 0;
}

/* ================================================================
 * Loader entry point
 * ================================================================ */

int loader_start(void)
{
    sqlite3_initialize();
    apply_sqlite_triggers();
    spoof_kstuff_identity();
    block_kstuff_lite();

    printf("[+] Loader started\n");
    return 0;
}
