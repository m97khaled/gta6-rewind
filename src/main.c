#include <sys/types.h>
#include <sys/proc.h>
#include <sys/user.h>
#include <sys/sysctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>

#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>
#include <ps5/nid.h>

#include "webui.h"
#include "tile_icon_png.h"

/* -------------------------------------------------------------------------
 * Configuration & Constants
 * ------------------------------------------------------------------------- */

#define APP_VERSION           "3.4.4"
#define PLDMGR_FALLBACK_HOST  "192.168.1.111:18460"
#define ZIP_IO_BUF_SIZE       (64U * 1024U)
#define ZIP32_MAX_ARCHIVE_BYTES 0xF0000000ULL
#define MAX_IMPORT_BYTES      (64ULL * 1024ULL * 1024ULL)

/* x86-64 Page-Table Walk flags */
#define PTE_PRESENT           0x001ULL
#define PTE_PS                0x080ULL
#define PTE_ADDR_MASK         0x000FFFFFFFFFF000ULL
#define PTE_2M_ADDR_MASK      0x000FFFFFFFE00000ULL
#define PTE_1G_ADDR_MASK      0x000FFFFFC0000000ULL

#define SAVE_DIR              "/user/home/1ea2f4da/savedata_prospero/PPSA38500"
#define AUTO_SLOT_NAME        "sdimg_sce_sdmemory"
#define TARGET_SAVE_PATH      SAVE_DIR "/" AUTO_SLOT_NAME
#define TARGET_TITLE_ID       "PPSA38500"
#define SANDBOX_DIR           "/mnt/sandbox"
#define SANDBOX_PREFIX        "PPSA38500_"

#define MANUAL_SLOT_COUNT     15
#define TOTAL_SLOTS           (1 + MANUAL_SLOT_COUNT) /* 0 = auto, 1..15 = SARC0000..SARC0014 */

#define BASE_DIR              "/data/gta6_rewind"
#define SNAPSHOTS_DIR         "/data/gta6_rewind/snapshots"
#define MANUAL_SNAPSHOTS_DIR  "/data/gta6_rewind/manual_snapshots"
#define RAM_SNAPSHOTS_DIR     "/data/gta6_rewind/ram_snapshots"
#define PRE_RESTORE_DIR       "/data/gta6_rewind/pre_restore"
#define METADATA_FILE         "/data/gta6_rewind/snapshots.db"
#define SETTINGS_FILE         "/data/gta6_rewind/settings.conf"
#define PID_FILE              "/data/gta6_rewind/daemon.pid"
#define UNDO_FILE             "/data/gta6_rewind/pre_restore/undo.bin"
#define UNDO_META_FILE        "/data/gta6_rewind/pre_restore/undo.meta"
#define RAM_UNDO_0_FILE       "/data/gta6_rewind/pre_restore/ram_undo_0.dat"
#define RAM_UNDO_1_FILE       "/data/gta6_rewind/pre_restore/ram_undo_1.dat"
#define RAM_UNDO_META_FILE    "/data/gta6_rewind/pre_restore/ram_undo.meta"

#define HTTP_PORT             18460
#define SELF_REPLACE_WAIT_MS  2000
#define POLL_INTERVAL_SEC     2
#define AUTO_SETTLE_SECONDS   5
#define EXIT_SETTLE_SECONDS   4
#define MANUAL_SETTLE_SECONDS 4
#define RAM_CROSS_SLOT_DEBOUNCE_MS 3000LL

#define STORAGE_WARN_BYTES    (1024ULL * 1024ULL * 1024ULL)   /* 1 GiB */
#define PRUNE_TARGET_BYTES    (750ULL * 1024ULL * 1024ULL)    /* 750 MiB */
#define WARN_REPEAT_STEP      (100ULL * 1024ULL * 1024ULL)    /* +100 MiB */

#define COPY_BUF_SIZE         (256 * 1024)
#define SOCK_SNDBUF_SIZE      (256 * 1024)
#define MAX_LABEL_LEN         96
#define MAX_TITLE_LEN         192
#define MAX_ID_LEN            64
#define MAX_SLOT_LEN          48
#define MAX_HTTP_HDR          16384
#define MAX_HTTP_BODY         8192

/* Live RAM Watcher & Guarded In-RAM Restore constants */
#define RAM_WATCH_MAX_SLOTS   4
#define RAM_WATCH_MIN_SIZE    0x1F0000ULL
#define RAM_WATCH_MAX_SIZE    0x240000ULL
#define RAM_EXACT_SLOT_SIZE   0x204000U
#define RAM_INJECT_CHUNK      (64U * 1024U)                   /* 64 KB */
#define RAM_WATCH_POLL_SEC    5
#define RAM_WATCH_VERIFY_SEC  2
#define RAM_ASAV_TS_OFFSET    0x20U
#define RAM_ASAV_TITLE_OFFSET 0x28U
#define RAM_TITLE_MAX_CHARS   96U

/* Experimental RAM Probe constants */
#define RAM_MAX_HITS          16
#define RAM_SCAN_CHUNK        (1024U * 1024U)                 /* 1 MB */
#define RAM_DUMP_SIZE         (2U * 1024U * 1024U)            /* 2 MB (0x200000) */
#define RAM_MAX_REGION_SIZE   (512ULL * 1024ULL * 1024ULL)    /* 512 MB */
#define RAM_PAGE_SIZE         4096U
#define RAM_ASAV_WINDOW       0x40U

/* -------------------------------------------------------------------------
 * PS5 Kernel Interfaces (libkernel)
 * Verified working 3120-byte notify_request_t layout
 * ------------------------------------------------------------------------- */

typedef struct notify_request {
    int     type;
    int     req_id;
    int     priority;
    int     msg_id;
    int     target_id;
    int     user_id;
    int     unk1;
    int     unk2;
    int     app_id;
    int     error_num;
    int     unk3;
    uint8_t use_icon_image_uri;
    char    message[1024];
    char    icon_uri[1024];
    char    unkstr[1027];
} notify_request_t;

_Static_assert(offsetof(notify_request_t, target_id) == 0x10, "target_id offset mismatch");
_Static_assert(offsetof(notify_request_t, use_icon_image_uri) == 0x2C, "use_icon_image_uri offset mismatch");
_Static_assert(offsetof(notify_request_t, message) == 45, "message offset must be 45");
_Static_assert(sizeof(notify_request_t) == 3120, "notify_request_t must be 3120 bytes");

int sceKernelSendNotificationRequest(int device, notify_request_t *req, size_t size, int blocking);
int sceKernelGetAppInfo(pid_t pid, void *info);
int sceKernelLoadStartModule(const char *path, size_t args, const void *argp,
                             uint32_t flags, const void *opts, int *res);
int sceKernelDlsym(int handle, const char *symbol, void **addrp);

/* PS5 Media-Tab Home Shortcut constants (loaded natively via sceKernelLoadStartModule) */
#define MEDIA_TILE_TITLE_ID   "GTAR00001"
#define MEDIA_TILE_APP_DIR    "/user/app/GTAR00001"
#define MEDIA_TILE_SYS_DIR    "/user/app/GTAR00001/sce_sys"
#define MEDIA_TILE_PARAM_PATH "/user/app/GTAR00001/sce_sys/param.json"
#define MEDIA_TILE_ICON_PATH  "/user/app/GTAR00001/sce_sys/icon0.png"
#define MEDIA_TILE_URL        "http://127.0.0.1:18460/"
#define APPINST_ERR_ALREADY_INITED    ((int)0x80990001U)
#define APPINST_ERR_ALREADY_INSTALLED ((int)0x80990002U)
#define MEDIA_TILE_TIMEOUT_SEC        12

static const char MEDIA_TILE_PARAM_JSON[] =
"{\n"
"  \"titleId\": \"GTAR00001\",\n"
"  \"applicationCategoryType\": 65536,\n"
"  \"deeplinkUri\": \"http://127.0.0.1:18460/\",\n"
"  \"localizedParameters\": {\n"
"    \"defaultLanguage\": \"en-US\",\n"
"    \"en-US\": {\n"
"      \"titleName\": \"GTA VI Rewind\"\n"
"    }\n"
"  }\n"
"}\n";

/* -------------------------------------------------------------------------
 * Custom Logo (128x128 Vice-City SVG), PWA Manifest & Payload Manager Repo
 * ------------------------------------------------------------------------- */

static const char PWA_MANIFEST_JSON[] =
"{\n"
"  \"name\": \"GTA VI Rewind\",\n"
"  \"short_name\": \"GTA6 Rewind\",\n"
"  \"description\": \"PS5 PPSA38500 Live RAM, Autosave & Manual Slot Vault\",\n"
"  \"start_url\": \"/\",\n"
"  \"display\": \"standalone\",\n"
"  \"background_color\": \"#0d1117\",\n"
"  \"theme_color\": \"#0d1117\",\n"
"  \"icons\": [\n"
"    {\n"
"      \"src\": \"/icon.png\",\n"
"      \"sizes\": \"512x512\",\n"
"      \"type\": \"image/png\",\n"
"      \"purpose\": \"any maskable\"\n"
"    },\n"
"    {\n"
"      \"src\": \"/icon.svg\",\n"
"      \"sizes\": \"any\",\n"
"      \"type\": \"image/svg+xml\",\n"
"      \"purpose\": \"any maskable\"\n"
"    }\n"
"  ]\n"
"}\n";

static const char PWA_ICON_SVG[] =
"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"128\" height=\"128\" viewBox=\"0 0 128 128\">"
"<defs><linearGradient id=\"vc\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">"
"<stop offset=\"0%\" stop-color=\"#ff3b9a\"/><stop offset=\"100%\" stop-color=\"#00e5ff\"/>"
"</linearGradient></defs>"
"<rect width=\"128\" height=\"128\" rx=\"26\" fill=\"#0d1117\"/>"
"<rect x=\"5\" y=\"5\" width=\"118\" height=\"118\" rx=\"22\" fill=\"none\" stroke=\"url(#vc)\" stroke-width=\"2.5\" opacity=\".45\"/>"
"<path d=\"M37 37A38 38 0 1 1 27 74\" fill=\"none\" stroke=\"url(#vc)\" stroke-width=\"9\" stroke-linecap=\"round\"/>"
"<polygon points=\"25,49 30,26 48,44\" fill=\"#ff3b9a\"/>"
"<text x=\"65\" y=\"75\" text-anchor=\"middle\" font-family=\"system-ui,-apple-system,sans-serif\" font-size=\"35\" font-weight=\"900\" letter-spacing=\"-1\" fill=\"#f8fafc\">VI</text>"
"<polygon points=\"64,86 70,92 64,98 58,92\" fill=\"url(#vc)\"/>"
"</svg>";

static const char *PLDMGR_ELF_CANDIDATES[] = {
    "/data/pldmgr/payloads/gta6-rewind.elf",
    "/data/pldmgr/payloads/local/gta6-rewind.elf",
    "/data/gta6_rewind/gta6-rewind.elf"
};

/* -------------------------------------------------------------------------
 * Streaming XXH64 (64-bit fast non-cryptographic hash for deduplication)
 * ------------------------------------------------------------------------- */

#define XXH_PRIME64_1 0x9E3779B185EBCA87ULL
#define XXH_PRIME64_2 0xC2B2AE3D27D4EB4FULL
#define XXH_PRIME64_3 0x165667B19E3779F9ULL
#define XXH_PRIME64_4 0x85EBCA77C2B2AE63ULL
#define XXH_PRIME64_5 0x27D4EB2F165667C5ULL

typedef struct {
    uint64_t total_len;
    uint64_t v1;
    uint64_t v2;
    uint64_t v3;
    uint64_t v4;
    uint8_t  mem[32];
    size_t   memsize;
} xxh64_state_t;

static inline uint64_t xxh_rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t xxh_read64(const void *ptr) {
    uint64_t val;
    memcpy(&val, ptr, sizeof(val));
    return val;
}

static inline uint32_t xxh_read32(const void *ptr) {
    uint32_t val;
    memcpy(&val, ptr, sizeof(val));
    return val;
}

static inline uint64_t xxh64_round(uint64_t acc, uint64_t input) {
    acc += input * XXH_PRIME64_2;
    acc = xxh_rotl64(acc, 31);
    acc *= XXH_PRIME64_1;
    return acc;
}

static inline uint64_t xxh64_merge_round(uint64_t acc, uint64_t val) {
    val = xxh64_round(0, val);
    acc ^= val;
    acc = acc * XXH_PRIME64_1 + XXH_PRIME64_4;
    return acc;
}

static void xxh64_init(xxh64_state_t *st, uint64_t seed) {
    memset(st, 0, sizeof(*st));
    st->v1 = seed + XXH_PRIME64_1 + XXH_PRIME64_2;
    st->v2 = seed + XXH_PRIME64_2;
    st->v3 = seed + 0;
    st->v4 = seed - XXH_PRIME64_1;
}

static void xxh64_update(xxh64_state_t *st, const void *input, size_t len) {
    const uint8_t *p = (const uint8_t *)input;
    const uint8_t *end = p + len;

    st->total_len += (uint64_t)len;

    if (st->memsize + len < 32) {
        memcpy(st->mem + st->memsize, p, len);
        st->memsize += len;
        return;
    }

    if (st->memsize > 0) {
        size_t fill = 32 - st->memsize;
        memcpy(st->mem + st->memsize, p, fill);
        st->v1 = xxh64_round(st->v1, xxh_read64(st->mem + 0));
        st->v2 = xxh64_round(st->v2, xxh_read64(st->mem + 8));
        st->v3 = xxh64_round(st->v3, xxh_read64(st->mem + 16));
        st->v4 = xxh64_round(st->v4, xxh_read64(st->mem + 24));
        p += fill;
        st->memsize = 0;
    }

    if (p + 32 <= end) {
        const uint8_t *limit = end - 32;
        uint64_t v1 = st->v1;
        uint64_t v2 = st->v2;
        uint64_t v3 = st->v3;
        uint64_t v4 = st->v4;
        do {
            v1 = xxh64_round(v1, xxh_read64(p));      p += 8;
            v2 = xxh64_round(v2, xxh_read64(p));      p += 8;
            v3 = xxh64_round(v3, xxh_read64(p));      p += 8;
            v4 = xxh64_round(v4, xxh_read64(p));      p += 8;
        } while (p <= limit);
        st->v1 = v1;
        st->v2 = v2;
        st->v3 = v3;
        st->v4 = v4;
    }

    if (p < end) {
        st->memsize = (size_t)(end - p);
        memcpy(st->mem, p, st->memsize);
    }
}

static uint64_t xxh64_digest(const xxh64_state_t *st) {
    uint64_t h64;
    const uint8_t *p = st->mem;
    const uint8_t *end = st->mem + st->memsize;

    if (st->total_len >= 32) {
        h64 = xxh_rotl64(st->v1, 1) + xxh_rotl64(st->v2, 7) +
              xxh_rotl64(st->v3, 12) + xxh_rotl64(st->v4, 18);
        h64 = xxh64_merge_round(h64, st->v1);
        h64 = xxh64_merge_round(h64, st->v2);
        h64 = xxh64_merge_round(h64, st->v3);
        h64 = xxh64_merge_round(h64, st->v4);
    } else {
        h64 = st->v3 + XXH_PRIME64_5;
    }

    h64 += st->total_len;

    while (p + 8 <= end) {
        uint64_t k1 = xxh64_round(0, xxh_read64(p));
        h64 ^= k1;
        h64 = xxh_rotl64(h64, 27) * XXH_PRIME64_1 + XXH_PRIME64_4;
        p += 8;
    }

    if (p + 4 <= end) {
        h64 ^= (uint64_t)xxh_read32(p) * XXH_PRIME64_1;
        h64 = xxh_rotl64(h64, 23) * XXH_PRIME64_2 + XXH_PRIME64_3;
        p += 4;
    }

    while (p < end) {
        h64 ^= (uint64_t)(*p) * XXH_PRIME64_5;
        h64 = xxh_rotl64(h64, 11) * XXH_PRIME64_1;
        p++;
    }

    h64 ^= h64 >> 33;
    h64 *= XXH_PRIME64_2;
    h64 ^= h64 >> 29;
    h64 *= XXH_PRIME64_3;
    h64 ^= h64 >> 32;

    return h64;
}

static uint64_t xxh64_oneshot(const void *data, size_t len) {
    xxh64_state_t st;
    xxh64_init(&st, 0);
    xxh64_update(&st, data, len);
    return xxh64_digest(&st);
}

/* -------------------------------------------------------------------------
 * Data Models & Global State
 * ------------------------------------------------------------------------- */

typedef struct {
    char     id[MAX_ID_LEN + 1];
    int64_t  timestamp;
    int64_t  save_ts;
    uint64_t size;
    uint64_t hash;
    int      pinned;
    char     kind[16];                  /* "ram", "auto", or "manual" */
    char     slot[MAX_SLOT_LEN + 1];    /* "ram_slot_0", "sdimg_sce_sdmemory", "sdimg_SAVEDATASARC0000..0014" */
    char     game_title[MAX_TITLE_LEN + 1];
    char     label[MAX_LABEL_LEN + 1];
} snapshot_t;

typedef struct {
    int      available;
    int64_t  timestamp;
    uint64_t size;
    uint64_t hash;
    char     target_slot[MAX_SLOT_LEN + 1];
    char     from_id[MAX_ID_LEN + 1];
    char     from_label[MAX_LABEL_LEN + 1];
} undo_info_t;

typedef struct {
    int      available;
    int64_t  timestamp;
    uint64_t hash0;
    uint64_t hash1;
    char     from_id[MAX_ID_LEN + 1];
    char     from_title[MAX_TITLE_LEN + 1];
} ram_undo_info_t;

typedef struct {
    int toasts_enabled;      /* Auto-Save Notifications toggle: default 1 */
    int cooldown_sec;        /* disk autosave cooldown: 0, 120, 300, 600; default 0 */
    int ram_cooldown_sec;    /* background RAM capture cooldown: 0, 60, 120, 300; default 60 */
    int auto_prune_enabled;  /* toggleable background RAM-only auto-prune: default 0 (OFF) */
    int auto_prune_limit_mb; /* 500, 750, 1000, 1500; default 750 */
    int stale_reminder_min;  /* 0 (Off), 5, 10, 15; default 0 */
    int auto_capture_paused; /* pause background LIVE RAM & DISK auto-saves: default 0 (false) */
    int auto_install_media_tile; /* auto-install Media tab shortcut on startup: default 1 (true) */
} settings_t;

typedef struct {
    int      is_manual;
    int      manual_idx;
    char     slot_name[MAX_SLOT_LEN + 1];
    char     target_path[256];

    int      exists;
    int64_t  mtime_sec;
    int64_t  mtime_nsec;
    uint64_t size;
    uint32_t mode;

    int      has_baseline;
    int64_t  baseline_mtime_sec;
    int64_t  baseline_mtime_nsec;
    uint64_t baseline_size;

    int      pending_change;
    int64_t  seen_mtime_sec;
    int64_t  seen_mtime_nsec;
    uint64_t seen_size;
    int64_t  stable_since_mono;

    int      has_last_hash;
    uint64_t last_hash;
} slot_watch_t;

typedef struct {
    slot_watch_t slots[TOTAL_SLOTS];

    int      prev_game_running;
    int      exit_check_pending;
    int64_t  exit_stable_since_mono;
    int64_t  exit_seen_mtime_sec;
    int64_t  exit_seen_mtime_nsec;
    uint64_t exit_seen_size;
    int      exit_seen_valid;

    int      has_last_auto_capture_mono;
    int64_t  last_auto_capture_mono;

    int      over_limit_notified;
    uint64_t last_notified_bytes;

    int64_t  last_save_activity_mono;
    int      stale_reminder_fired;

    char     last_known_mission[MAX_TITLE_LEN + 1];
    char     last_event[256];
} watcher_state_t;

typedef struct {
    uint64_t auto_bytes;
    uint64_t manual_bytes;
    uint64_t ram_bytes;
    uint64_t snapshots_bytes;
    uint64_t pinned_bytes;
    uint64_t unpinned_bytes;
    uint64_t keepers_bytes;
    uint64_t pre_restore_bytes;
    uint64_t total_bytes;
} storage_stats_t;

typedef struct {
    uint64_t addr;
    uint64_t region_size;
    int      has_last_hash;
    uint64_t last_hash;
    int      pending_verify;
    uint64_t pending_hash;
    int64_t  last_save_ts;
    char     last_game_title[MAX_TITLE_LEN + 1];
} ram_watch_slot_t;

typedef struct {
    int              active;
    pid_t            locked_pid;
    size_t           slot_count;
    int              need_rediscover;
    int              last_err;
    int              has_last_capture_mono;
    int64_t          last_capture_mono;
    int              has_last_debounce_ms;
    int64_t          last_debounce_ms;
    ram_watch_slot_t slots[RAM_WATCH_MAX_SLOTS];
} ram_watcher_state_t;

typedef struct {
    int      index;
    pid_t    pid;
    char     proc_name[32];
    uint64_t addr;
    uint32_t asav_offset;
    uint64_t region_start;
    uint64_t region_size;
    size_t   read_len;
    uint64_t hash;
    uint64_t prev_hash;
    int      changed;
    int      last_ret;
    int      last_errno;
    uint8_t  preview[64];
} ram_hit_t;

typedef struct {
    char     name[32];
    pid_t    pid;
    int      vmmap_ret;
    int      vmmap_errno;
    size_t   rw_regions;
    int      test_attempted;
    uint64_t test_addr;
    int      test_ret;
    int      test_errno;
    uint64_t bytes_scanned;
    size_t   hits_found;
} ram_proc_diag_t;

/*
 * Lock discipline:
 * - g_ram_io_mutex serializes live RAM I/O (watcher cycle vs ram-inject / ram-undo / snapshot-now).
 * - g_ram_mutex briefly protects g_ram_watch and g_ram_hits.
 * - g_mutex protects g_snaps, g_settings, g_undo, g_ram_undo, g_watcher.
 * - NEVER hold g_mutex and g_ram_mutex simultaneously.
 */
static pthread_mutex_t g_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ram_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_ram_io_mutex = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t g_running = 1;
static int g_srv_fd = -1;
static int g_export_in_progress = 0; /* protected by g_mutex; pauses background auto-prune during ZIP export */
static uint32_t g_crc32_table[256];

static snapshot_t         *g_snaps = NULL;
static size_t              g_snap_count = 0;
static size_t              g_snap_cap = 0;

static undo_info_t         g_undo;
static ram_undo_info_t     g_ram_undo;
static settings_t          g_settings = {
    .toasts_enabled = 1,
    .cooldown_sec = 0,
    .ram_cooldown_sec = 60,
    .auto_prune_enabled = 0,
    .auto_prune_limit_mb = 750,
    .stale_reminder_min = 0,
    .auto_capture_paused = 0,
    .auto_install_media_tile = 1
};
static watcher_state_t     g_watcher;
static char                g_ps5_ip[64] = "127.0.0.1";

static ram_watcher_state_t g_ram_watch;
static ram_hit_t           g_ram_hits[RAM_MAX_HITS];
static size_t              g_ram_hit_count = 0;

static char                g_pldmgr_icons_json[4096];
static size_t              g_pldmgr_icons_json_len = 0;

/* -------------------------------------------------------------------------
 * Utility Helpers
 * ------------------------------------------------------------------------- */

static int64_t monotonic_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec;
    }
    return (int64_t)time(NULL);
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
    }
    return (int64_t)time(NULL) * 1000LL;
}

static void format_bytes(uint64_t bytes, char *buf, size_t sz) {
    if (bytes < 1024ULL) {
        snprintf(buf, sz, "%" PRIu64 " B", bytes);
    } else if (bytes < 1024ULL * 1024ULL) {
        snprintf(buf, sz, "%.1f KB", (double)bytes / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        snprintf(buf, sz, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    } else {
        snprintf(buf, sz, "%.2f GB", (double)bytes / (1024.0 * 1024.0 * 1024.0));
    }
}

static void bytes_to_hex(const uint8_t *src, size_t len, char *dst, size_t dst_sz) {
    static const char hex[] = "0123456789abcdef";
    size_t max_bytes = (dst_sz > 0) ? (dst_sz - 1) / 2 : 0;
    if (len > max_bytes) len = max_bytes;
    for (size_t i = 0; i < len; i++) {
        dst[i * 2]     = hex[(src[i] >> 4) & 0x0F];
        dst[i * 2 + 1] = hex[src[i] & 0x0F];
    }
    if (dst_sz > 0) dst[len * 2] = '\0';
}

static size_t base64_encode(const uint8_t *src, size_t len, char *dst, size_t dst_sz) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < len; i += 3) {
        if (o + 5 > dst_sz) break;
        uint32_t v = ((uint32_t)src[i]) << 16;
        if (i + 1 < len) v |= ((uint32_t)src[i + 1]) << 8;
        if (i + 2 < len) v |= (uint32_t)src[i + 2];
        dst[o++] = tbl[(v >> 18) & 0x3F];
        dst[o++] = tbl[(v >> 12) & 0x3F];
        dst[o++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        dst[o++] = (i + 2 < len) ? tbl[v & 0x3F] : '=';
    }
    if (dst_sz > 0) dst[o] = '\0';
    return o;
}

static void init_pldmgr_icons_json(void) {
    char b64[3072];
    base64_encode((const uint8_t *)PWA_ICON_SVG, sizeof(PWA_ICON_SVG) - 1, b64, sizeof(b64));
    int n = snprintf(g_pldmgr_icons_json, sizeof(g_pldmgr_icons_json),
                     "{\"icons\":{\"gta6-rewind\":\"data:image/svg+xml;base64,%s\"}}\n", b64);
    g_pldmgr_icons_json_len = (n > 0 && (size_t)n < sizeof(g_pldmgr_icons_json)) ? (size_t)n : 0;
}

static void crc32_init_table(void) {
    for (uint32_t i = 0; i < 256U; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        }
        g_crc32_table[i] = c;
    }
}

static uint32_t crc32_update(uint32_t crc, const uint8_t *buf, size_t len) {
    uint32_t c = crc ^ 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) {
        c = g_crc32_table[(c ^ buf[i]) & 0xFFU] ^ (c >> 8);
    }
    return c ^ 0xFFFFFFFFU;
}

static int send_ps5_toast_raw(const char *msg, int *out_errno) {
    notify_request_t req;
    bzero(&req, sizeof(req));
    req.target_id = -1;
    req.use_icon_image_uri = 0;
    snprintf(req.message, sizeof(req.message), "%s", msg ? msg : "");
    errno = 0;
    int ret = sceKernelSendNotificationRequest(0, &req, sizeof(req), 0);
    if (out_errno) {
        *out_errno = errno;
    }
    return ret;
}

static void ps5_notify_always(const char *fmt, ...) {
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    send_ps5_toast_raw(msg, NULL);
}

static void ps5_notify_autosave(int enabled, const char *fmt, ...) {
    if (!enabled) return;
    char msg[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    send_ps5_toast_raw(msg, NULL);
}

static void set_last_event_locked(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(g_watcher.last_event, sizeof(g_watcher.last_event), fmt, ap);
    va_end(ap);
}

static void sanitize_text(const char *src, char *dst, size_t dst_sz) {
    size_t out = 0;
    if (!src || dst_sz == 0) {
        if (dst_sz > 0) dst[0] = '\0';
        return;
    }
    while (*src && out + 1 < dst_sz) {
        unsigned char c = (unsigned char)*src++;
        if (c == '\t' || c == '\r' || c == '\n') c = ' ';
        else if (c < 0x20 || c == 0x7f) continue;
        dst[out++] = (char)c;
    }
    while (out > 0 && dst[out - 1] == ' ') out--;
    size_t lead = 0;
    while (lead < out && dst[lead] == ' ') lead++;
    if (lead > 0 && lead < out) {
        memmove(dst, dst + lead, out - lead);
        out -= lead;
    } else if (lead == out) {
        out = 0;
    }
    dst[out] = '\0';
}

static void parse_asav_header(const uint8_t *buf, size_t buf_len,
                              int64_t *out_save_ts, char *out_title, size_t out_title_sz) {
    if (out_save_ts) *out_save_ts = 0;
    if (out_title && out_title_sz > 0) out_title[0] = '\0';

    if (!buf || buf_len < RAM_ASAV_TITLE_OFFSET + 2 || memcmp(buf, "ASAV", 4) != 0) {
        return;
    }

    uint64_t raw_ts = 0;
    memcpy(&raw_ts, buf + RAM_ASAV_TS_OFFSET, sizeof(raw_ts));
    if (out_save_ts && raw_ts >= 946684800ULL && raw_ts <= 4102444800ULL) {
        *out_save_ts = (int64_t)raw_ts;
    }

    if (out_title && out_title_sz > 1) {
        char raw_utf8[320];
        size_t o = 0;
        size_t max_chars = RAM_TITLE_MAX_CHARS;
        size_t avail_chars = (buf_len - RAM_ASAV_TITLE_OFFSET) / 2;
        if (avail_chars < max_chars) max_chars = avail_chars;

        for (size_t i = 0; i < max_chars; i++) {
            size_t off = RAM_ASAV_TITLE_OFFSET + i * 2;
            uint16_t ch = (uint16_t)buf[off] | ((uint16_t)buf[off + 1] << 8);
            if (ch == 0) break;
            if (ch == '\t' || ch == '\r' || ch == '\n') {
                if (o + 1 < sizeof(raw_utf8)) raw_utf8[o++] = ' ';
            } else if (ch < 0x20 || ch == 0x7F) {
                continue;
            } else if (ch < 0x80) {
                if (o + 1 < sizeof(raw_utf8)) raw_utf8[o++] = (char)ch;
            } else if (ch < 0x800) {
                if (o + 2 < sizeof(raw_utf8)) {
                    raw_utf8[o++] = (char)(0xC0 | (ch >> 6));
                    raw_utf8[o++] = (char)(0x80 | (ch & 0x3F));
                }
            } else if (ch >= 0xD800 && ch <= 0xDFFF) {
                continue;
            } else {
                if (o + 3 < sizeof(raw_utf8)) {
                    raw_utf8[o++] = (char)(0xE0 | (ch >> 12));
                    raw_utf8[o++] = (char)(0x80 | ((ch >> 6) & 0x3F));
                    raw_utf8[o++] = (char)(0x80 | (ch & 0x3F));
                }
            }
        }
        raw_utf8[o] = '\0';
        sanitize_text(raw_utf8, out_title, out_title_sz);
    }
}

static void clean_mission_name(const char *raw, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!raw || !raw[0]) return;
    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    if (strncasecmp(p, "(Autosave)", 10) == 0) {
        p += 10;
        while (*p == ' ' || *p == '\t') p++;
    }
    sanitize_text(p, out, out_sz);
}

static void record_last_known_mission_locked(const char *raw_title) {
    char cleaned[MAX_TITLE_LEN + 1];
    clean_mission_name(raw_title, cleaned, sizeof(cleaned));
    if (cleaned[0]) {
        snprintf(g_watcher.last_known_mission, sizeof(g_watcher.last_known_mission), "%s", cleaned);
    }
}

static bool try_read_asav_mission_from_file(const char *path, char *out_mission, size_t out_sz) {
    if (!out_mission || out_sz == 0) return false;
    out_mission[0] = '\0';
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    uint8_t hdr[256];
    ssize_t r = read(fd, hdr, sizeof(hdr));
    close(fd);
    if (r <= (ssize_t)RAM_ASAV_TITLE_OFFSET || memcmp(hdr, "ASAV", 4) != 0) {
        return false;
    }
    char raw_title[MAX_TITLE_LEN + 1];
    parse_asav_header(hdr, (size_t)r, NULL, raw_title, sizeof(raw_title));
    clean_mission_name(raw_title, out_mission, out_sz);
    return out_mission[0] != '\0';
}

static void format_disk_backup_title(int64_t ts, const char *mission, char *out, size_t out_sz) {
    static const char *const MONTHS[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    if (mission && mission[0]) {
        snprintf(out, out_sz, "Disk Backup \xC2\xB7 %s", mission);
        return;
    }
    time_t t = (time_t)(ts > 0 ? ts : time(NULL));
    struct tm tm_buf;
    localtime_r(&t, &tm_buf);
    int mon = (tm_buf.tm_mon >= 0 && tm_buf.tm_mon < 12) ? tm_buf.tm_mon : 0;
    snprintf(out, out_sz, "Save Backup \xC2\xB7 %s %d, %02d:%02d",
             MONTHS[mon], tm_buf.tm_mday, tm_buf.tm_hour, tm_buf.tm_min);
}

static bool is_valid_snap_id(const char *id) {
    if (!id || !id[0]) return false;
    size_t len = strlen(id);
    if (len == 0 || len > MAX_ID_LEN) return false;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        if (!isalnum(c) && c != '_' && c != '-') return false;
    }
    return true;
}

static int slot_index_from_name(const char *slot) {
    if (!slot || !slot[0]) return -1;
    if (strcmp(slot, AUTO_SLOT_NAME) == 0) return 0;
    const char *pfx = "sdimg_SAVEDATASARC";
    size_t plen = strlen(pfx);
    if (strncmp(slot, pfx, plen) == 0 && strlen(slot) == plen + 4) {
        for (int i = 0; i < 4; i++) {
            if (!isdigit((unsigned char)slot[plen + i])) return -1;
        }
        int num = atoi(slot + plen);
        if (num >= 0 && num < MANUAL_SLOT_COUNT) return 1 + num;
    }
    return -1;
}

static bool is_valid_slot_for_kind(const char *kind, const char *slot) {
    if (!kind || !slot || !slot[0]) return false;
    if (strcmp(kind, "ram") == 0) return is_valid_snap_id(slot);
    return slot_index_from_name(slot) >= 0;
}

static void slot_target_path(const char *slot, char *buf, size_t sz) {
    snprintf(buf, sz, "%s/%s", SAVE_DIR, slot);
}

static void init_watcher_slots_locked(void) {
    memset(&g_watcher, 0, sizeof(g_watcher));

    g_watcher.slots[0].is_manual = 0;
    g_watcher.slots[0].manual_idx = -1;
    snprintf(g_watcher.slots[0].slot_name, sizeof(g_watcher.slots[0].slot_name), "%s", AUTO_SLOT_NAME);
    snprintf(g_watcher.slots[0].target_path, sizeof(g_watcher.slots[0].target_path), "%s", TARGET_SAVE_PATH);

    for (int i = 0; i < MANUAL_SLOT_COUNT; i++) {
        slot_watch_t *sw = &g_watcher.slots[1 + i];
        sw->is_manual = 1;
        sw->manual_idx = i;
        snprintf(sw->slot_name, sizeof(sw->slot_name), "sdimg_SAVEDATASARC%04d", i);
        snprintf(sw->target_path, sizeof(sw->target_path), "%s/%s", SAVE_DIR, sw->slot_name);
    }
}

static void detect_ps5_ip(void) {
    struct ifaddrs *ifaddr = NULL;
    if (getifaddrs(&ifaddr) != 0) return;
    for (struct ifaddrs *ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET) continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip))) continue;
        if (strcmp(ip, "127.0.0.1") == 0 || strncmp(ip, "169.254.", 8) == 0) continue;
        snprintf(g_ps5_ip, sizeof(g_ps5_ip), "%s", ip);
        break;
    }
    freeifaddrs(ifaddr);
}

static void request_daemon_shutdown(void) {
    g_running = 0;
    int fd = g_srv_fd;
    if (fd >= 0) {
        g_srv_fd = -1;
        shutdown(fd, SHUT_RDWR);
        close(fd);
    }
}

/* -------------------------------------------------------------------------
 * Live Check: Is PPSA38500 Running? + Target PID Resolution
 * ------------------------------------------------------------------------- */

static void find_probe_target_pids(pid_t *out_game_pid, pid_t *out_shellcore_pid) {
    if (out_game_pid) *out_game_pid = 0;
    if (out_shellcore_pid) *out_shellcore_pid = 0;

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t buf_size = 0;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0 || buf_size == 0) return;

    buf_size += buf_size / 8 + 4096;
    uint8_t *buf = (uint8_t *)malloc(buf_size);
    if (!buf) return;

    if (sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
        free(buf);
        return;
    }

    pid_t appinfo_game_pid = 0;
    pid_t eboot_game_pid = 0;
    pid_t shell_pid = 0;

    size_t offset = 0;
    while (offset + sizeof(struct kinfo_proc) <= buf_size) {
        struct kinfo_proc *ki = (struct kinfo_proc *)(buf + offset);
        if (ki->ki_structsize <= 0) break;
        if (offset + (size_t)ki->ki_structsize > buf_size) break;

        if (!shell_pid && strcmp(ki->ki_comm, "SceShellCore") == 0) {
            shell_pid = ki->ki_pid;
        }
        if (!appinfo_game_pid) {
            uint8_t raw_buf[0x100];
            memset(raw_buf, 0, sizeof(raw_buf));
            if (sceKernelGetAppInfo(ki->ki_pid, raw_buf) == 0 &&
                memcmp(raw_buf + 0x10, TARGET_TITLE_ID, 9) == 0) {
                appinfo_game_pid = ki->ki_pid;
            }
        }
        if (!eboot_game_pid && strcmp(ki->ki_comm, "eboot.bin") == 0) {
            eboot_game_pid = ki->ki_pid;
        }
        offset += (size_t)ki->ki_structsize;
    }

    free(buf);
    if (out_game_pid) *out_game_pid = appinfo_game_pid ? appinfo_game_pid : eboot_game_pid;
    if (out_shellcore_pid) *out_shellcore_pid = shell_pid;
}

static bool is_game_running(pid_t *out_pid, const char **out_method) {
    if (out_pid) *out_pid = 0;
    if (out_method) *out_method = "none";

    DIR *d = opendir(SANDBOX_DIR);
    if (d) {
        struct dirent *ent;
        size_t pfx_len = strlen(SANDBOX_PREFIX);
        while ((ent = readdir(d)) != NULL) {
            if (strncmp(ent->d_name, SANDBOX_PREFIX, pfx_len) == 0) {
                closedir(d);
                if (out_method) *out_method = "sandbox";
                return true;
            }
        }
        closedir(d);
    }

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t buf_size = 0;
    if (sysctl(mib, 4, NULL, &buf_size, NULL, 0) != 0 || buf_size == 0) return false;

    buf_size += buf_size / 8 + 4096;
    uint8_t *buf = (uint8_t *)malloc(buf_size);
    if (!buf) return false;

    if (sysctl(mib, 4, buf, &buf_size, NULL, 0) != 0) {
        free(buf);
        return false;
    }

    bool running = false;
    size_t offset = 0;
    while (offset + sizeof(struct kinfo_proc) <= buf_size) {
        struct kinfo_proc *ki = (struct kinfo_proc *)(buf + offset);
        if (ki->ki_structsize <= 0) break;
        if (offset + (size_t)ki->ki_structsize > buf_size) break;

        uint8_t raw_buf[0x100];
        memset(raw_buf, 0, sizeof(raw_buf));
        if (sceKernelGetAppInfo(ki->ki_pid, raw_buf) == 0) {
            if (memcmp(raw_buf + 0x10, TARGET_TITLE_ID, 9) == 0) {
                running = true;
                if (out_pid) *out_pid = ki->ki_pid;
                if (out_method) *out_method = "appinfo";
                break;
            }
        }
        offset += (size_t)ki->ki_structsize;
    }

    free(buf);
    return running;
}

/* Verify that a specific PID is still PPSA38500 (not exited or recycled) */
static bool is_pid_ppsa38500(pid_t pid) {
    if (pid <= 0) return false;

    uint8_t raw_buf[0x100];
    memset(raw_buf, 0, sizeof(raw_buf));
    if (sceKernelGetAppInfo(pid, raw_buf) == 0 &&
        memcmp(raw_buf + 0x10, TARGET_TITLE_ID, 9) == 0) {
        return true;
    }

    pid_t game_pid = 0;
    pid_t shell_pid = 0;
    find_probe_target_pids(&game_pid, &shell_pid);
    if (game_pid > 0 && game_pid == pid && (shell_pid <= 0 || pid != shell_pid)) {
        return is_game_running(NULL, NULL);
    }
    return false;
}

/* -------------------------------------------------------------------------
 * File I/O Helpers (Atomic Writes, Hashing, In-Place Restore + 0600 Hygiene)
 * ------------------------------------------------------------------------- */

static int write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -errno;
        }
        if (n == 0) return -EIO;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static int read_exact_file(const char *path, uint8_t *dst, size_t expected_len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0) {
        int err = -errno;
        close(fd);
        return err;
    }
    if ((uint64_t)st.st_size != (uint64_t)expected_len) {
        close(fd);
        return -EINVAL;
    }
    size_t done = 0;
    while (done < expected_len) {
        ssize_t r = read(fd, dst + done, expected_len - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            close(fd);
            return err;
        }
        if (r == 0) {
            close(fd);
            return -EIO;
        }
        done += (size_t)r;
    }
    close(fd);
    return 0;
}

static int write_bytes_atomic(const char *path, const void *data, size_t len) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);

    int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -errno;

    int rc = write_all_fd(fd, data, len);
    if (rc == 0 && fsync(fd) != 0) rc = -errno;
    close(fd);

    if (rc != 0) {
        unlink(tmp_path);
        return rc;
    }
    if (rename(tmp_path, path) != 0) {
        rc = -errno;
        unlink(tmp_path);
        return rc;
    }
    return 0;
}

static int hash_file_xxh64(const char *path, uint64_t *out_size, uint64_t *out_hash) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -errno;

    uint8_t *buf = (uint8_t *)malloc(COPY_BUF_SIZE);
    if (!buf) {
        close(fd);
        return -ENOMEM;
    }

    xxh64_state_t xxh;
    xxh64_init(&xxh, 0);
    uint64_t total = 0;

    for (;;) {
        ssize_t r = read(fd, buf, COPY_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            int err = -errno;
            free(buf);
            close(fd);
            return err;
        }
        if (r == 0) break;
        xxh64_update(&xxh, buf, (size_t)r);
        total += (uint64_t)r;
    }

    free(buf);
    close(fd);
    if (out_size) *out_size = total;
    if (out_hash) *out_hash = xxh64_digest(&xxh);
    return 0;
}

static int stage_copy_and_hash(const char *src_path,
                               const char *tmp_path,
                               const struct stat *expected_st,
                               uint64_t *out_size,
                               uint64_t *out_hash) {
    int src_fd = open(src_path, O_RDONLY);
    if (src_fd < 0) return -errno;

    int dst_fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dst_fd < 0) {
        int err = -errno;
        close(src_fd);
        return err;
    }

    uint8_t *buf = (uint8_t *)malloc(COPY_BUF_SIZE);
    if (!buf) {
        close(src_fd);
        close(dst_fd);
        unlink(tmp_path);
        return -ENOMEM;
    }

    xxh64_state_t xxh;
    xxh64_init(&xxh, 0);
    uint64_t total = 0;
    int rc = 0;

    for (;;) {
        ssize_t r = read(src_fd, buf, COPY_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;
        xxh64_update(&xxh, buf, (size_t)r);
        rc = write_all_fd(dst_fd, buf, (size_t)r);
        if (rc != 0) break;
        total += (uint64_t)r;
    }

    free(buf);
    close(src_fd);

    if (rc == 0 && fsync(dst_fd) != 0) rc = -errno;
    close(dst_fd);

    if (rc != 0) {
        unlink(tmp_path);
        return rc;
    }

    if (expected_st != NULL) {
        struct stat st_after;
        if (stat(src_path, &st_after) != 0) {
            unlink(tmp_path);
            return -errno;
        }
        if (st_after.st_mtim.tv_sec != expected_st->st_mtim.tv_sec ||
            st_after.st_mtim.tv_nsec != expected_st->st_mtim.tv_nsec ||
            st_after.st_size != expected_st->st_size) {
            unlink(tmp_path);
            return -EAGAIN;
        }
    }

    if (out_size) *out_size = total;
    if (out_hash) *out_hash = xxh64_digest(&xxh);
    return 0;
}

static int copy_file_buffered(const char *src_path,
                              const char *dst_path,
                              uint64_t *out_bytes) {
    int src_fd = open(src_path, O_RDONLY);
    if (src_fd < 0) return -errno;

    int dst_fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dst_fd < 0) {
        int err = -errno;
        close(src_fd);
        return err;
    }

    uint8_t *buf = (uint8_t *)malloc(COPY_BUF_SIZE);
    if (!buf) {
        close(src_fd);
        close(dst_fd);
        unlink(dst_path);
        return -ENOMEM;
    }

    uint64_t total = 0;
    int rc = 0;
    for (;;) {
        ssize_t r = read(src_fd, buf, COPY_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;
        rc = write_all_fd(dst_fd, buf, (size_t)r);
        if (rc != 0) break;
        total += (uint64_t)r;
    }

    free(buf);
    close(src_fd);
    if (rc == 0 && fsync(dst_fd) != 0) rc = -errno;
    close(dst_fd);

    if (rc != 0) {
        unlink(dst_path);
        return rc;
    }
    if (out_bytes) *out_bytes = total;
    return 0;
}

static int copy_file_atomic(const char *src_path,
                            const char *dst_path,
                            uint64_t *out_size,
                            uint64_t *out_hash) {
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", dst_path);

    int rc = stage_copy_and_hash(src_path, tmp_path, NULL, out_size, out_hash);
    if (rc != 0) return rc;
    if (rename(tmp_path, dst_path) != 0) {
        rc = -errno;
        unlink(tmp_path);
        return rc;
    }
    return 0;
}

static int restore_file_in_place(const char *src_path,
                                 const char *dst_path,
                                 uint64_t *out_size,
                                 uint64_t *out_hash) {
    int src_fd = open(src_path, O_RDONLY);
    if (src_fd < 0) return -errno;

    int dst_fd = open(dst_path, O_WRONLY | O_TRUNC);
    if (dst_fd < 0 && errno == ENOENT) {
        dst_fd = open(dst_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    }
    if (dst_fd < 0) {
        int err = -errno;
        close(src_fd);
        return err;
    }

    uint8_t *buf = (uint8_t *)malloc(COPY_BUF_SIZE);
    if (!buf) {
        close(src_fd);
        close(dst_fd);
        return -ENOMEM;
    }

    xxh64_state_t xxh;
    xxh64_init(&xxh, 0);
    uint64_t total = 0;
    int rc = 0;

    for (;;) {
        ssize_t r = read(src_fd, buf, COPY_BUF_SIZE);
        if (r < 0) {
            if (errno == EINTR) continue;
            rc = -errno;
            break;
        }
        if (r == 0) break;
        xxh64_update(&xxh, buf, (size_t)r);
        rc = write_all_fd(dst_fd, buf, (size_t)r);
        if (rc != 0) break;
        total += (uint64_t)r;
    }

    free(buf);
    close(src_fd);

    if (rc == 0 && fsync(dst_fd) != 0) rc = -errno;
    close(dst_fd);

    if (rc != 0) return rc;

    chmod(dst_path, 0600);

    if (out_size) *out_size = total;
    if (out_hash) *out_hash = xxh64_digest(&xxh);
    return 0;
}

static int ensure_dir(const char *path) {
    if (mkdir(path, 0777) == 0 || errno == EEXIST) return 0;
    return -errno;
}

static void cleanup_tmp_in_dir(const char *dir_path) {
    DIR *d = opendir(dir_path);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (nlen > 4 && strcmp(ent->d_name + nlen - 4, ".tmp") == 0) {
            char full[512];
            snprintf(full, sizeof(full), "%s/%s", dir_path, ent->d_name);
            unlink(full);
        }
    }
    closedir(d);
}

/* -------------------------------------------------------------------------
 * Dynamic String Buffer & JSON Escaping
 * ------------------------------------------------------------------------- */

typedef struct {
    char  *data;
    size_t len;
    size_t cap;
} strbuf_t;

static void sb_init(strbuf_t *sb) {
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static void sb_free(strbuf_t *sb) {
    free(sb->data);
    sb->data = NULL;
    sb->len = 0;
    sb->cap = 0;
}

static int sb_reserve(strbuf_t *sb, size_t extra) {
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return 0;
    size_t new_cap = sb->cap ? sb->cap * 2 : 4096;
    while (new_cap < need) new_cap *= 2;
    char *p = (char *)realloc(sb->data, new_cap);
    if (!p) return -ENOMEM;
    sb->data = p;
    sb->cap = new_cap;
    return 0;
}

static int sb_append_mem(strbuf_t *sb, const char *s, size_t n) {
    if (sb_reserve(sb, n) != 0) return -ENOMEM;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static int sb_append_str(strbuf_t *sb, const char *s) {
    return sb_append_mem(sb, s, strlen(s));
}

static int sb_appendf(strbuf_t *sb, const char *fmt, ...) {
    va_list ap, ap2;
    va_start(ap, fmt);
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        return -EINVAL;
    }
    if (sb_reserve(sb, (size_t)need) != 0) {
        va_end(ap2);
        return -ENOMEM;
    }
    vsnprintf(sb->data + sb->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
    return 0;
}

static int sb_append_json_str(strbuf_t *sb, const char *s) {
    if (sb_append_mem(sb, "\"", 1) != 0) return -ENOMEM;
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            unsigned char c = *p;
            if (c == '"') {
                if (sb_append_mem(sb, "\\\"", 2) != 0) return -ENOMEM;
            } else if (c == '\\') {
                if (sb_append_mem(sb, "\\\\", 2) != 0) return -ENOMEM;
            } else if (c == '\b') {
                if (sb_append_mem(sb, "\\b", 2) != 0) return -ENOMEM;
            } else if (c == '\f') {
                if (sb_append_mem(sb, "\\f", 2) != 0) return -ENOMEM;
            } else if (c == '\n') {
                if (sb_append_mem(sb, "\\n", 2) != 0) return -ENOMEM;
            } else if (c == '\r') {
                if (sb_append_mem(sb, "\\r", 2) != 0) return -ENOMEM;
            } else if (c == '\t') {
                if (sb_append_mem(sb, "\\t", 2) != 0) return -ENOMEM;
            } else if (c < 0x20) {
                char esc[8];
                snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)c);
                if (sb_append_str(sb, esc) != 0) return -ENOMEM;
            } else {
                if (sb_append_mem(sb, (const char *)p, 1) != 0) return -ENOMEM;
            }
        }
    }
    return sb_append_mem(sb, "\"", 1);
}

/* -------------------------------------------------------------------------
 * Snapshot List, Settings & Undo Persistence (caller holds g_mutex)
 * ------------------------------------------------------------------------- */

static int64_t snap_effective_ts(const snapshot_t *s) {
    return (s->save_ts > 0) ? s->save_ts : s->timestamp;
}

static int snap_cmp_desc(const void *a, const void *b) {
    const snapshot_t *sa = (const snapshot_t *)a;
    const snapshot_t *sb = (const snapshot_t *)b;
    int64_t ta = snap_effective_ts(sa);
    int64_t tb = snap_effective_ts(sb);
    if (tb > ta) return 1;
    if (tb < ta) return -1;
    if (sb->timestamp > sa->timestamp) return 1;
    if (sb->timestamp < sa->timestamp) return -1;
    return strcmp(sb->id, sa->id);
}

static void sort_snapshots_locked(void) {
    if (g_snap_count > 1) {
        qsort(g_snaps, g_snap_count, sizeof(snapshot_t), snap_cmp_desc);
    }
}

static int find_snapshot_idx_locked(const char *id) {
    for (size_t i = 0; i < g_snap_count; i++) {
        if (strcmp(g_snaps[i].id, id) == 0) return (int)i;
    }
    return -1;
}

static int find_newest_snap_by_slot_hash_locked(const char *slot, uint64_t hash) {
    for (size_t i = 0; i < g_snap_count; i++) {
        if (strcmp(g_snaps[i].slot, slot) == 0 && g_snaps[i].hash == hash) return (int)i;
    }
    return -1;
}

static int find_newest_ram_snap_by_hash_locked(uint64_t hash) {
    for (size_t i = 0; i < g_snap_count; i++) {
        if (strcmp(g_snaps[i].kind, "ram") == 0 && g_snaps[i].hash == hash) return (int)i;
    }
    return -1;
}

static int find_latest_snap_for_slot_locked(const char *slot) {
    for (size_t i = 0; i < g_snap_count; i++) {
        if (strcmp(g_snaps[i].slot, slot) == 0) return (int)i;
    }
    return -1;
}

static int add_snapshot_mem_locked(const snapshot_t *snap) {
    if (g_snap_count == g_snap_cap) {
        size_t new_cap = g_snap_cap ? g_snap_cap * 2 : 32;
        snapshot_t *p = (snapshot_t *)realloc(g_snaps, new_cap * sizeof(snapshot_t));
        if (!p) return -ENOMEM;
        g_snaps = p;
        g_snap_cap = new_cap;
    }
    g_snaps[g_snap_count++] = *snap;
    return 0;
}

static void snap_file_path_for(const char *kind, const char *id, char *buf, size_t sz) {
    if (kind && strcmp(kind, "ram") == 0) {
        snprintf(buf, sz, "%s/%s.dat", RAM_SNAPSHOTS_DIR, id);
    } else if (kind && strcmp(kind, "manual") == 0) {
        snprintf(buf, sz, "%s/%s.bin", MANUAL_SNAPSHOTS_DIR, id);
    } else {
        snprintf(buf, sz, "%s/%s.bin", SNAPSHOTS_DIR, id);
    }
}

static storage_stats_t calc_storage_locked(void) {
    storage_stats_t s;
    memset(&s, 0, sizeof(s));
    for (size_t i = 0; i < g_snap_count; i++) {
        s.snapshots_bytes += g_snaps[i].size;
        if (strcmp(g_snaps[i].kind, "ram") == 0) s.ram_bytes += g_snaps[i].size;
        else if (strcmp(g_snaps[i].kind, "manual") == 0) s.manual_bytes += g_snaps[i].size;
        else s.auto_bytes += g_snaps[i].size;

        if (g_snaps[i].pinned) s.pinned_bytes += g_snaps[i].size;
        else s.unpinned_bytes += g_snaps[i].size;

        if (g_snaps[i].pinned || strcmp(g_snaps[i].kind, "manual") == 0) {
            s.keepers_bytes += g_snaps[i].size;
        }
    }
    struct stat ust;
    if (stat(UNDO_FILE, &ust) == 0) s.pre_restore_bytes += (uint64_t)ust.st_size;
    if (stat(RAM_UNDO_0_FILE, &ust) == 0) s.pre_restore_bytes += (uint64_t)ust.st_size;
    if (stat(RAM_UNDO_1_FILE, &ust) == 0) s.pre_restore_bytes += (uint64_t)ust.st_size;
    s.total_bytes = s.snapshots_bytes + s.pre_restore_bytes;
    return s;
}

static int save_snapshots_locked(void) {
    strbuf_t sb;
    sb_init(&sb);
    for (size_t i = 0; i < g_snap_count; i++) {
        const snapshot_t *s = &g_snaps[i];
        if (sb_appendf(&sb, "%s\t%" PRId64 "\t%" PRIu64 "\t%016" PRIx64 "\t%d\t%s\t%s\t%" PRId64 "\t%s\t%s\n",
                       s->id, s->timestamp, s->size, s->hash, s->pinned ? 1 : 0,
                       s->kind, s->slot, s->save_ts, s->game_title, s->label) != 0) {
            sb_free(&sb);
            return -ENOMEM;
        }
    }
    int rc = write_bytes_atomic(METADATA_FILE, sb.data ? sb.data : "", sb.len);
    sb_free(&sb);
    return rc;
}

static int save_settings_locked(void) {
    char buf[384];
    int n = snprintf(buf, sizeof(buf),
                     "toasts=%d\n"
                     "cooldown=%d\n"
                     "ram_cooldown=%d\n"
                     "auto_prune_enabled=%d\n"
                     "auto_prune_limit_mb=%d\n"
                     "stale_reminder_min=%d\n"
                     "auto_capture_paused=%d\n"
                     "auto_install_media_tile=%d\n",
                     g_settings.toasts_enabled ? 1 : 0,
                     g_settings.cooldown_sec,
                     g_settings.ram_cooldown_sec,
                     g_settings.auto_prune_enabled ? 1 : 0,
                     g_settings.auto_prune_limit_mb,
                     g_settings.stale_reminder_min,
                     g_settings.auto_capture_paused ? 1 : 0,
                     g_settings.auto_install_media_tile ? 1 : 0);
    if (n < 0) return -EINVAL;
    return write_bytes_atomic(SETTINGS_FILE, buf, (size_t)n);
}

static void load_settings_locked(void) {
    g_settings.toasts_enabled = 1;
    g_settings.cooldown_sec = 0;
    g_settings.ram_cooldown_sec = 60;      /* default 1m */
    g_settings.auto_prune_enabled = 0;     /* strict default OFF */
    g_settings.auto_prune_limit_mb = 750;  /* default 750 MB */
    g_settings.stale_reminder_min = 0;     /* default Off */
    g_settings.auto_capture_paused = 0;    /* default active (not paused) */
    g_settings.auto_install_media_tile = 1;/* default ON */

    FILE *f = fopen(SETTINGS_FILE, "r");
    if (!f) {
        save_settings_locked();
        return;
    }
    char line[128];
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "toasts=", 7) == 0) {
            g_settings.toasts_enabled = atoi(line + 7) ? 1 : 0;
        } else if (strncmp(line, "cooldown=", 9) == 0) {
            int cd = atoi(line + 9);
            if (cd == 0 || cd == 120 || cd == 300 || cd == 600) g_settings.cooldown_sec = cd;
        } else if (strncmp(line, "ram_cooldown=", 13) == 0) {
            int rcd = atoi(line + 13);
            if (rcd == 0 || rcd == 60 || rcd == 120 || rcd == 300) g_settings.ram_cooldown_sec = rcd;
        } else if (strncmp(line, "auto_prune_enabled=", 19) == 0) {
            g_settings.auto_prune_enabled = atoi(line + 19) ? 1 : 0;
        } else if (strncmp(line, "auto_prune_limit_mb=", 20) == 0) {
            int mb = atoi(line + 20);
            if (mb == 500 || mb == 750 || mb == 1000 || mb == 1500) g_settings.auto_prune_limit_mb = mb;
        } else if (strncmp(line, "stale_reminder_min=", 19) == 0) {
            int sm = atoi(line + 19);
            if (sm == 0 || sm == 5 || sm == 10 || sm == 15) g_settings.stale_reminder_min = sm;
        } else if (strncmp(line, "auto_capture_paused=", 20) == 0) {
            g_settings.auto_capture_paused = atoi(line + 20) ? 1 : 0;
        } else if (strncmp(line, "auto_install_media_tile=", 24) == 0) {
            g_settings.auto_install_media_tile = atoi(line + 24) ? 1 : 0;
        }
    }
    fclose(f);
}

static int save_undo_meta_locked(void) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "timestamp=%" PRId64 "\nsize=%" PRIu64 "\nhash=%016" PRIx64
                     "\ntarget_slot=%s\nfrom_id=%s\nfrom_label=%s\n",
                     g_undo.timestamp, g_undo.size, g_undo.hash,
                     g_undo.target_slot[0] ? g_undo.target_slot : AUTO_SLOT_NAME,
                     g_undo.from_id, g_undo.from_label);
    if (n < 0) return -EINVAL;
    return write_bytes_atomic(UNDO_META_FILE, buf, (size_t)n);
}

static void load_undo_meta_locked(void) {
    memset(&g_undo, 0, sizeof(g_undo));
    struct stat st;
    if (stat(UNDO_FILE, &st) != 0) return;

    g_undo.available = 1;
    g_undo.size = (uint64_t)st.st_size;
    g_undo.timestamp = (int64_t)st.st_mtim.tv_sec;
    snprintf(g_undo.target_slot, sizeof(g_undo.target_slot), "%s", AUTO_SLOT_NAME);

    FILE *f = fopen(UNDO_META_FILE, "r");
    if (!f) {
        uint64_t sz = 0, h = 0;
        if (hash_file_xxh64(UNDO_FILE, &sz, &h) == 0) {
            g_undo.size = sz;
            g_undo.hash = h;
        }
        return;
    }

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (strncmp(line, "timestamp=", 10) == 0) g_undo.timestamp = (int64_t)strtoll(line + 10, NULL, 10);
        else if (strncmp(line, "size=", 5) == 0) g_undo.size = (uint64_t)strtoull(line + 5, NULL, 10);
        else if (strncmp(line, "hash=", 5) == 0) g_undo.hash = (uint64_t)strtoull(line + 5, NULL, 16);
        else if (strncmp(line, "target_slot=", 12) == 0) {
            if (slot_index_from_name(line + 12) >= 0)
                snprintf(g_undo.target_slot, sizeof(g_undo.target_slot), "%s", line + 12);
        } else if (strncmp(line, "from_id=", 8) == 0) {
            snprintf(g_undo.from_id, sizeof(g_undo.from_id), "%s", line + 8);
        } else if (strncmp(line, "from_label=", 11) == 0) {
            sanitize_text(line + 11, g_undo.from_label, sizeof(g_undo.from_label));
        }
    }
    fclose(f);
    g_undo.size = (uint64_t)st.st_size;
}

static int save_ram_undo_meta_locked(void) {
    char buf[512];
    int n = snprintf(buf, sizeof(buf),
                     "timestamp=%" PRId64 "\nhash0=%016" PRIx64 "\nhash1=%016" PRIx64
                     "\nfrom_id=%s\nfrom_title=%s\n",
                     g_ram_undo.timestamp, g_ram_undo.hash0, g_ram_undo.hash1,
                     g_ram_undo.from_id, g_ram_undo.from_title);
    if (n < 0) return -EINVAL;
    return write_bytes_atomic(RAM_UNDO_META_FILE, buf, (size_t)n);
}

static void load_ram_undo_meta_locked(void) {
    memset(&g_ram_undo, 0, sizeof(g_ram_undo));
    struct stat st0, st1;
    if (stat(RAM_UNDO_0_FILE, &st0) != 0 || stat(RAM_UNDO_1_FILE, &st1) != 0) return;
    if ((uint64_t)st0.st_size != RAM_EXACT_SLOT_SIZE || (uint64_t)st1.st_size != RAM_EXACT_SLOT_SIZE) return;

    g_ram_undo.available = 1;
    g_ram_undo.timestamp = (int64_t)st0.st_mtim.tv_sec;

    FILE *f = fopen(RAM_UNDO_META_FILE, "r");
    if (!f) return;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (strncmp(line, "timestamp=", 10) == 0) g_ram_undo.timestamp = (int64_t)strtoll(line + 10, NULL, 10);
        else if (strncmp(line, "hash0=", 6) == 0) g_ram_undo.hash0 = (uint64_t)strtoull(line + 6, NULL, 16);
        else if (strncmp(line, "hash1=", 6) == 0) g_ram_undo.hash1 = (uint64_t)strtoull(line + 6, NULL, 16);
        else if (strncmp(line, "from_id=", 8) == 0) snprintf(g_ram_undo.from_id, sizeof(g_ram_undo.from_id), "%s", line + 8);
        else if (strncmp(line, "from_title=", 11) == 0) sanitize_text(line + 11, g_ram_undo.from_title, sizeof(g_ram_undo.from_title));
    }
    fclose(f);
}

static void recover_dir_snapshots_locked(const char *dir_path, const char *kind, const char *ext, int *dirty) {
    DIR *d = opendir(dir_path);
    if (!d) return;

    size_t elen = strlen(ext);
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
        size_t nlen = strlen(ent->d_name);
        if (nlen <= elen || strcmp(ent->d_name + nlen - elen, ext) != 0) continue;
        if (nlen - elen > MAX_ID_LEN) continue;
        char id[MAX_ID_LEN + 1];
        memcpy(id, ent->d_name, nlen - elen);
        id[nlen - elen] = '\0';
        if (!is_valid_snap_id(id) || find_snapshot_idx_locked(id) >= 0) continue;

        char fpath[512];
        snap_file_path_for(kind, id, fpath, sizeof(fpath));
        struct stat st;
        if (stat(fpath, &st) != 0 || !S_ISREG(st.st_mode)) continue;

        uint64_t sz = 0, h = 0;
        if (hash_file_xxh64(fpath, &sz, &h) != 0) continue;

        snapshot_t s;
        memset(&s, 0, sizeof(s));
        snprintf(s.id, sizeof(s.id), "%s", id);
        s.timestamp = (int64_t)st.st_mtim.tv_sec;
        s.save_ts = s.timestamp;
        s.size = sz;
        s.hash = h;
        s.pinned = 0;
        snprintf(s.kind, sizeof(s.kind), "%s", kind);

        if (strcmp(kind, "ram") == 0) {
            snprintf(s.slot, sizeof(s.slot), "ram_live");
            int fd = open(fpath, O_RDONLY);
            if (fd >= 0) {
                uint8_t hdr[256];
                ssize_t r = read(fd, hdr, sizeof(hdr));
                close(fd);
                if (r > (ssize_t)RAM_ASAV_TITLE_OFFSET) {
                    int64_t parsed_ts = 0;
                    parse_asav_header(hdr, (size_t)r, &parsed_ts, s.game_title, sizeof(s.game_title));
                    if (parsed_ts > 0) s.save_ts = parsed_ts;
                }
            }
        } else if (strcmp(kind, "manual") == 0) {
            const char *sarc = strstr(id, "SARC");
            if (sarc && strlen(sarc) >= 8 &&
                isdigit((unsigned char)sarc[4]) && isdigit((unsigned char)sarc[5]) &&
                isdigit((unsigned char)sarc[6]) && isdigit((unsigned char)sarc[7])) {
                char tmp_slot[MAX_SLOT_LEN + 1];
                snprintf(tmp_slot, sizeof(tmp_slot), "sdimg_SAVEDATA%.8s", sarc);
                if (slot_index_from_name(tmp_slot) >= 1) snprintf(s.slot, sizeof(s.slot), "%s", tmp_slot);
                else snprintf(s.slot, sizeof(s.slot), "sdimg_SAVEDATASARC0000");
            } else {
                snprintf(s.slot, sizeof(s.slot), "sdimg_SAVEDATASARC0000");
            }
        } else {
            snprintf(s.slot, sizeof(s.slot), "%s", AUTO_SLOT_NAME);
        }

        add_snapshot_mem_locked(&s);
        *dirty = 1;
    }
    closedir(d);
}

static void load_snapshots_locked(void) {
    g_snap_count = 0;
    int dirty = 0;

    FILE *f = fopen(METADATA_FILE, "r");
    if (f) {
        char line[1024];
        while (fgets(line, sizeof(line), f)) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) line[--len] = '\0';
            if (len == 0) continue;

            char *fields[10] = {0};
            int nf = 0;
            char *p = line;
            fields[nf++] = p;
            while (*p && nf < 10) {
                if (*p == '\t') {
                    *p = '\0';
                    fields[nf++] = p + 1;
                }
                p++;
            }
            if (nf < 5 || !is_valid_snap_id(fields[0]) || find_snapshot_idx_locked(fields[0]) >= 0) {
                dirty = 1;
                continue;
            }

            snapshot_t s;
            memset(&s, 0, sizeof(s));
            snprintf(s.id, sizeof(s.id), "%s", fields[0]);
            s.timestamp = (int64_t)strtoll(fields[1], NULL, 10);
            s.save_ts = s.timestamp;
            s.hash = (uint64_t)strtoull(fields[3], NULL, 16);
            s.pinned = atoi(fields[4]) ? 1 : 0;

            int known_kind = (nf >= 7 && fields[5] &&
                              (strcmp(fields[5], "auto") == 0 ||
                               strcmp(fields[5], "manual") == 0 ||
                               strcmp(fields[5], "ram") == 0));

            if (known_kind && nf >= 9 && fields[6] && is_valid_slot_for_kind(fields[5], fields[6])) {
                snprintf(s.kind, sizeof(s.kind), "%s", fields[5]);
                snprintf(s.slot, sizeof(s.slot), "%s", fields[6]);
                int64_t sts = (int64_t)strtoll(fields[7], NULL, 10);
                s.save_ts = (sts > 0) ? sts : s.timestamp;
                if (fields[8]) sanitize_text(fields[8], s.game_title, sizeof(s.game_title));
                if (nf >= 10 && fields[9]) sanitize_text(fields[9], s.label, sizeof(s.label));
            } else if (known_kind && fields[6] && is_valid_slot_for_kind(fields[5], fields[6])) {
                snprintf(s.kind, sizeof(s.kind), "%s", fields[5]);
                snprintf(s.slot, sizeof(s.slot), "%s", fields[6]);
                if (nf >= 8 && fields[7]) sanitize_text(fields[7], s.label, sizeof(s.label));
                dirty = 1;
            } else {
                snprintf(s.kind, sizeof(s.kind), "auto");
                snprintf(s.slot, sizeof(s.slot), "%s", AUTO_SLOT_NAME);
                if (nf >= 6 && fields[5]) sanitize_text(fields[5], s.label, sizeof(s.label));
                dirty = 1;
            }

            char fpath[512];
            snap_file_path_for(s.kind, s.id, fpath, sizeof(fpath));
            struct stat st;
            if (stat(fpath, &st) != 0) {
                dirty = 1;
                continue;
            }
            s.size = (uint64_t)st.st_size;
            add_snapshot_mem_locked(&s);
        }
        fclose(f);
    }

    recover_dir_snapshots_locked(SNAPSHOTS_DIR, "auto", ".bin", &dirty);
    recover_dir_snapshots_locked(MANUAL_SNAPSHOTS_DIR, "manual", ".bin", &dirty);
    recover_dir_snapshots_locked(RAM_SNAPSHOTS_DIR, "ram", ".dat", &dirty);

    sort_snapshots_locked();
    if (dirty || !f) save_snapshots_locked();

    for (int i = 0; i < TOTAL_SLOTS; i++) {
        slot_watch_t *sw = &g_watcher.slots[i];
        int idx = find_latest_snap_for_slot_locked(sw->slot_name);
        if (idx >= 0) {
            sw->has_last_hash = 1;
            sw->last_hash = g_snaps[idx].hash;
        } else {
            sw->has_last_hash = 0;
            sw->last_hash = 0;
        }
    }

    /* Seed last_known_mission from newest LIVE RAM snapshot if present */
    for (size_t i = 0; i < g_snap_count; i++) {
        if (strcmp(g_snaps[i].kind, "ram") == 0 && g_snaps[i].game_title[0]) {
            record_last_known_mission_locked(g_snaps[i].game_title);
            break;
        }
    }
}

/* -------------------------------------------------------------------------
 * Core Operations: Disk Capture, RAM Save, Restore, Undo, Prune, FixPerms
 * ------------------------------------------------------------------------- */

static void refresh_slot_watcher_after_restore_locked(int slot_idx, uint64_t restored_hash) {
    if (slot_idx < 0 || slot_idx >= TOTAL_SLOTS) return;
    slot_watch_t *sw = &g_watcher.slots[slot_idx];
    struct stat st;
    if (stat(sw->target_path, &st) == 0) {
        sw->exists = 1;
        sw->mtime_sec = (int64_t)st.st_mtim.tv_sec;
        sw->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
        sw->size = (uint64_t)st.st_size;
        sw->mode = (uint32_t)(st.st_mode & 07777);

        sw->has_baseline = 1;
        sw->baseline_mtime_sec = (int64_t)st.st_mtim.tv_sec;
        sw->baseline_mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
        sw->baseline_size = (uint64_t)st.st_size;
    }
    sw->pending_change = 0;
    sw->has_last_hash = 1;
    sw->last_hash = restored_hash;

    if (slot_idx == 0) g_watcher.exit_check_pending = 0;
}

static void generate_disk_snap_id_locked(time_t now, const slot_watch_t *sw, char *out_id, size_t sz) {
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);
    char base[48];
    if (sw->is_manual) {
        snprintf(base, sizeof(base), "%04d%02d%02d_%02d%02d%02d_SARC%04d",
                 tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                 tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, sw->manual_idx);
    } else {
        snprintf(base, sizeof(base), "%04d%02d%02d_%02d%02d%02d",
                 tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
                 tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);
    }
    snprintf(out_id, sz, "%s", base);
    int suffix = 1;
    while (find_snapshot_idx_locked(out_id) >= 0) {
        snprintf(out_id, sz, "%s_%02d", base, suffix++);
    }
}

static void generate_ram_snap_id_locked(time_t ts, uint64_t hash, char *out_id, size_t sz) {
    struct tm tm_buf;
    localtime_r(&ts, &tm_buf);
    uint32_t hash8 = (uint32_t)(hash >> 32);
    char base[56];
    snprintf(base, sizeof(base), "ram_%04d%02d%02d_%02d%02d%02d_%08x",
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec, hash8);
    snprintf(out_id, sz, "%s", base);
    int suffix = 1;
    while (find_snapshot_idx_locked(out_id) >= 0) {
        snprintf(out_id, sz, "%s_%02d", base, suffix++);
    }
}

/*
 * Toggleable background auto-prune (STRICTLY OFF by default).
 * When enabled, ONLY removes the oldest UNPINNED LIVE RAM snapshots once total
 * storage exceeds auto_prune_limit_mb. NEVER deletes Pinned, Manual, Disk Auto,
 * or Undo backups.
 */
static size_t auto_prune_ram_if_enabled_locked(void) {
    if (!g_settings.auto_prune_enabled || g_export_in_progress > 0) return 0;

    int limit_mb = g_settings.auto_prune_limit_mb;
    if (limit_mb != 500 && limit_mb != 750 && limit_mb != 1000 && limit_mb != 1500) {
        limit_mb = 750;
    }
    uint64_t limit_bytes = (uint64_t)limit_mb * 1024ULL * 1024ULL;

    storage_stats_t st = calc_storage_locked();
    if (st.total_bytes <= limit_bytes) return 0;

    size_t deleted = 0;
    uint64_t freed = 0;

    while (st.total_bytes > limit_bytes) {
        int victim = -1;
        for (int i = (int)g_snap_count - 1; i >= 0; i--) {
            if (!g_snaps[i].pinned && strcmp(g_snaps[i].kind, "ram") == 0) {
                victim = i;
                break;
            }
        }
        if (victim < 0) break;

        char fpath[512];
        snap_file_path_for(g_snaps[victim].kind, g_snaps[victim].id, fpath, sizeof(fpath));
        uint64_t sz = g_snaps[victim].size;
        unlink(fpath);

        if (st.total_bytes >= sz) st.total_bytes -= sz;
        else st.total_bytes = 0;
        freed += sz;
        deleted++;

        if ((size_t)victim + 1 < g_snap_count) {
            memmove(&g_snaps[victim], &g_snaps[victim + 1],
                    (g_snap_count - (size_t)victim - 1) * sizeof(snapshot_t));
        }
        g_snap_count--;
    }

    if (deleted > 0) {
        save_snapshots_locked();
        st = calc_storage_locked();
        if (st.total_bytes < STORAGE_WARN_BYTES) {
            g_watcher.over_limit_notified = 0;
            g_watcher.last_notified_bytes = 0;
        }
        char freed_str[32];
        format_bytes(freed, freed_str, sizeof(freed_str));
        set_last_event_locked("Auto-pruned %zu unpinned LIVE RAM snapshot(s) (%s freed, limit %d MB)",
                              deleted, freed_str, limit_mb);
    }
    return deleted;
}

static void check_storage_toast_locked(const char *capture_toast_msg, int always_notify) {
    storage_stats_t st = calc_storage_locked();
    int toasts = g_settings.toasts_enabled;
    if (st.total_bytes >= STORAGE_WARN_BYTES) {
        if (!g_watcher.over_limit_notified ||
            st.total_bytes >= g_watcher.last_notified_bytes + WARN_REPEAT_STEP) {
            char tot_str[32];
            format_bytes(st.total_bytes, tot_str, sizeof(tot_str));
            g_watcher.over_limit_notified = 1;
            g_watcher.last_notified_bytes = st.total_bytes;
            if (always_notify) {
                ps5_notify_always("%s | Storage WARNING: %s (>= 1 GB)", capture_toast_msg, tot_str);
            } else {
                ps5_notify_autosave(toasts, "%s | Storage WARNING: %s (>= 1 GB)", capture_toast_msg, tot_str);
            }
            return;
        }
    } else {
        g_watcher.over_limit_notified = 0;
        g_watcher.last_notified_bytes = 0;
    }
    if (always_notify) {
        ps5_notify_always("%s", capture_toast_msg);
    } else {
        ps5_notify_autosave(toasts, "%s", capture_toast_msg);
    }
}

static int commit_ram_snapshot(int ram_slot_idx,
                               int is_manual_btn,
                               const uint8_t *buf,
                               size_t buf_len,
                               uint64_t hash,
                               int64_t parsed_save_ts,
                               const char *game_title,
                               char *out_msg,
                               size_t out_msg_sz,
                               int *out_dup,
                               snapshot_t *out_snap) {
    if (out_dup) *out_dup = 0;
    if (out_snap) memset(out_snap, 0, sizeof(*out_snap));

    time_t now = time(NULL);
    int64_t effective_ts = (parsed_save_ts > 0) ? parsed_save_ts : (int64_t)now;

    char id[MAX_ID_LEN + 1];
    pthread_mutex_lock(&g_mutex);
    int exist = find_newest_ram_snap_by_hash_locked(hash);
    if (exist >= 0) {
        if (out_dup) *out_dup = 1;
        if (out_snap) *out_snap = g_snaps[exist];
        snprintf(out_msg, out_msg_sz, "Matches existing RAM snapshot %s.dat", g_snaps[exist].id);
        pthread_mutex_unlock(&g_mutex);
        return 0;
    }
    generate_ram_snap_id_locked((time_t)effective_ts, hash, id, sizeof(id));
    pthread_mutex_unlock(&g_mutex);

    char final_path[512];
    snap_file_path_for("ram", id, final_path, sizeof(final_path));
    int rc = write_bytes_atomic(final_path, buf, buf_len);
    if (rc != 0) {
        snprintf(out_msg, out_msg_sz, "Failed writing RAM snapshot (errno %d)", -rc);
        return rc;
    }

    snapshot_t s;
    memset(&s, 0, sizeof(s));
    snprintf(s.id, sizeof(s.id), "%s", id);
    s.timestamp = (int64_t)now;
    s.save_ts = effective_ts;
    s.size = (uint64_t)buf_len;
    s.hash = hash;
    s.pinned = 0;
    snprintf(s.kind, sizeof(s.kind), "ram");
    snprintf(s.slot, sizeof(s.slot), "ram_slot_%d", ram_slot_idx);
    if (game_title && game_title[0]) {
        sanitize_text(game_title, s.game_title, sizeof(s.game_title));
    }
    s.label[0] = '\0';

    pthread_mutex_lock(&g_mutex);
    exist = find_newest_ram_snap_by_hash_locked(hash);
    if (exist >= 0) {
        unlink(final_path);
        if (out_dup) *out_dup = 1;
        if (out_snap) *out_snap = g_snaps[exist];
        snprintf(out_msg, out_msg_sz, "Matches existing RAM snapshot %s.dat", g_snaps[exist].id);
        pthread_mutex_unlock(&g_mutex);
        return 0;
    }

    if (add_snapshot_mem_locked(&s) != 0) {
        unlink(final_path);
        snprintf(out_msg, out_msg_sz, "Out of memory storing RAM snapshot metadata");
        pthread_mutex_unlock(&g_mutex);
        return -ENOMEM;
    }
    sort_snapshots_locked();
    save_snapshots_locked();

    /* Track last known mission name for smart DISK auto-naming */
    if (s.game_title[0]) {
        record_last_known_mission_locked(s.game_title);
    }

    /* Reset stale-save reminder timer on any newly captured LIVE RAM save */
    g_watcher.last_save_activity_mono = monotonic_sec();
    g_watcher.stale_reminder_fired = 0;

    auto_prune_ram_if_enabled_locked();

    const char *disp = s.game_title[0] ? s.game_title : "Live RAM save";
    char sz_str[32];
    format_bytes(s.size, sz_str, sizeof(sz_str));
    set_last_event_locked("Live RAM captured: %s (%s)", disp, sz_str);
    snprintf(out_msg, out_msg_sz, "Captured %s (%s)", disp, sz_str);

    char toast_msg[320];
    snprintf(toast_msg, sizeof(toast_msg), "GTA6 Rewind: Captured %s", disp);
    check_storage_toast_locked(toast_msg, is_manual_btn ? 1 : 0);

    if (out_snap) *out_snap = s;
    pthread_mutex_unlock(&g_mutex);
    return 0;
}

static int capture_slot_snapshot_locked(int slot_idx,
                                        int is_manual_btn,
                                        const char *trigger_tag,
                                        const struct stat *expected_st,
                                        char *out_msg,
                                        size_t out_msg_sz,
                                        int *out_dedup,
                                        int *out_existing_idx,
                                        char *out_new_id,
                                        size_t out_new_id_sz) {
    if (out_dedup) *out_dedup = 0;
    if (out_existing_idx) *out_existing_idx = -1;
    if (out_new_id && out_new_id_sz > 0) out_new_id[0] = '\0';

    if (slot_idx < 0 || slot_idx >= TOTAL_SLOTS) {
        snprintf(out_msg, out_msg_sz, "Invalid slot index");
        return -EINVAL;
    }

    slot_watch_t *sw = &g_watcher.slots[slot_idx];
    const char *kind = sw->is_manual ? "manual" : "auto";

    struct stat cur_st;
    if (stat(sw->target_path, &cur_st) != 0) {
        snprintf(out_msg, out_msg_sz, "Target save file not found");
        return -ENOENT;
    }
    if (!S_ISREG(cur_st.st_mode)) {
        snprintf(out_msg, out_msg_sz, "Target path is not a regular file");
        return -EINVAL;
    }

    time_t now = time(NULL);
    char id[MAX_ID_LEN + 1];
    generate_disk_snap_id_locked(now, sw, id, sizeof(id));

    char final_path[512];
    char tmp_path[512];
    snap_file_path_for(kind, id, final_path, sizeof(final_path));
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", final_path);

    uint64_t snap_size = 0;
    uint64_t snap_hash = 0;
    const struct stat *verify_st = is_manual_btn ? &cur_st : expected_st;
    int rc = stage_copy_and_hash(sw->target_path, tmp_path, verify_st, &snap_size, &snap_hash);
    if (rc == -EAGAIN) {
        snprintf(out_msg, out_msg_sz, "Save file changed during read; will retry after settling");
        return -EAGAIN;
    }
    if (rc != 0) {
        snprintf(out_msg, out_msg_sz, "Failed to copy save file (errno %d)", -rc);
        return rc;
    }

    int existing_idx = find_newest_snap_by_slot_hash_locked(sw->slot_name, snap_hash);
    int latest_for_slot = find_latest_snap_for_slot_locked(sw->slot_name);
    int is_dup = 0;

    if (sw->is_manual && existing_idx >= 0) {
        /* Deduplicate manual slot captures against all existing snapshots for this slot (across restarts) */
        is_dup = 1;
    } else if (is_manual_btn) {
        if (latest_for_slot >= 0 && g_snaps[latest_for_slot].hash == snap_hash) {
            is_dup = 1;
            existing_idx = latest_for_slot;
        } else if (sw->has_last_hash && snap_hash == sw->last_hash && existing_idx >= 0) {
            is_dup = 1;
        }
    } else {
        if (sw->has_last_hash && snap_hash == sw->last_hash) {
            is_dup = 1;
        }
    }

    if (is_dup) {
        unlink(tmp_path);
        sw->exists = 1;
        sw->mtime_sec = (int64_t)cur_st.st_mtim.tv_sec;
        sw->mtime_nsec = (int64_t)cur_st.st_mtim.tv_nsec;
        sw->size = (uint64_t)cur_st.st_size;
        sw->mode = (uint32_t)(cur_st.st_mode & 07777);
        sw->has_baseline = 1;
        sw->baseline_mtime_sec = sw->mtime_sec;
        sw->baseline_mtime_nsec = sw->mtime_nsec;
        sw->baseline_size = sw->size;
        sw->has_last_hash = 1;
        sw->last_hash = snap_hash;
        sw->pending_change = 0;

        set_last_event_locked("Unchanged %s (#%016" PRIx64 ")", sw->slot_name, snap_hash);
        if (out_dedup) *out_dedup = 1;
        if (out_existing_idx) *out_existing_idx = existing_idx;
        if (existing_idx >= 0) {
            snprintf(out_msg, out_msg_sz, "Matches existing snapshot %s.bin", g_snaps[existing_idx].id);
        } else {
            snprintf(out_msg, out_msg_sz, "No changes detected (duplicate 64-bit hash)");
        }
        return 0;
    }

    if (rename(tmp_path, final_path) != 0) {
        rc = -errno;
        unlink(tmp_path);
        snprintf(out_msg, out_msg_sz, "Atomic rename failed (errno %d)", -rc);
        return rc;
    }

    snapshot_t s;
    memset(&s, 0, sizeof(s));
    snprintf(s.id, sizeof(s.id), "%s", id);
    s.timestamp = (int64_t)now;
    s.save_ts = (int64_t)cur_st.st_mtim.tv_sec > 0 ? (int64_t)cur_st.st_mtim.tv_sec : (int64_t)now;
    s.size = snap_size;
    s.hash = snap_hash;
    s.pinned = 0;
    snprintf(s.kind, sizeof(s.kind), "%s", kind);
    snprintf(s.slot, sizeof(s.slot), "%s", sw->slot_name);
    s.game_title[0] = '\0';
    s.label[0] = '\0';

    /* Smart auto-naming for DISK autosaves: unencrypted ASAV header -> last known mission -> Save Backup date */
    if (!sw->is_manual) {
        char mission[MAX_TITLE_LEN + 1] = {0};
        if (!try_read_asav_mission_from_file(final_path, mission, sizeof(mission)) &&
            g_watcher.last_known_mission[0]) {
            snprintf(mission, sizeof(mission), "%s", g_watcher.last_known_mission);
        }
        format_disk_backup_title(s.save_ts, mission, s.game_title, sizeof(s.game_title));
    }

    if (add_snapshot_mem_locked(&s) != 0) {
        unlink(final_path);
        snprintf(out_msg, out_msg_sz, "Out of memory storing snapshot metadata");
        return -ENOMEM;
    }
    sort_snapshots_locked();
    save_snapshots_locked();

    sw->exists = 1;
    sw->mtime_sec = (int64_t)cur_st.st_mtim.tv_sec;
    sw->mtime_nsec = (int64_t)cur_st.st_mtim.tv_nsec;
    sw->size = snap_size;
    sw->mode = (uint32_t)(cur_st.st_mode & 07777);

    sw->has_baseline = 1;
    sw->baseline_mtime_sec = sw->mtime_sec;
    sw->baseline_mtime_nsec = sw->mtime_nsec;
    sw->baseline_size = snap_size;
    sw->pending_change = 0;

    sw->has_last_hash = 1;
    sw->last_hash = snap_hash;

    if (!sw->is_manual) {
        g_watcher.has_last_auto_capture_mono = 1;
        g_watcher.last_auto_capture_mono = monotonic_sec();
    } else {
        /* Reset stale-save reminder timer on newly captured Manual save */
        g_watcher.last_save_activity_mono = monotonic_sec();
        g_watcher.stale_reminder_fired = 0;
    }

    auto_prune_ram_if_enabled_locked();

    if (out_new_id && out_new_id_sz > 0) snprintf(out_new_id, out_new_id_sz, "%s", id);

    char sz_str[32];
    format_bytes(snap_size, sz_str, sizeof(sz_str));

    char slot_short[24];
    if (sw->is_manual) snprintf(slot_short, sizeof(slot_short), "Slot %02d", sw->manual_idx);
    else snprintf(slot_short, sizeof(slot_short), "Disk Autosave");

    set_last_event_locked("%s %s captured: %s (%s)", trigger_tag, slot_short, id, sz_str);
    snprintf(out_msg, out_msg_sz, "Saved %s snapshot %s (%s)", slot_short, id, sz_str);

    char toast_msg[256];
    snprintf(toast_msg, sizeof(toast_msg), "GTA6 Rewind: %s %s saved (%s)",
             trigger_tag, slot_short, sz_str);
    check_storage_toast_locked(toast_msg, (is_manual_btn || sw->is_manual) ? 1 : 0);
    return 0;
}

/*
 * v3.1 Hot-Swap policy:
 * - kind: "manual" (SARC0000..SARC0014): ALLOWED while PPSA38500 is running (no Unsafe Override needed).
 * - kind: "auto" (sdimg_sce_sdmemory): STRICTLY LOCKED while running unless force == 1.
 * - kind: "ram": use POST /api/ram-inject.
 */
static int restore_snapshot_locked(const char *id, int force, char *out_msg, size_t out_msg_sz) {
    int idx = find_snapshot_idx_locked(id);
    if (idx < 0) {
        snprintf(out_msg, out_msg_sz, "Snapshot not found");
        return -ENOENT;
    }

    snapshot_t target_snap = g_snaps[idx];
    if (strcmp(target_snap.kind, "ram") == 0) {
        snprintf(out_msg, out_msg_sz, "Use Inject RAM (/api/ram-inject) to restore LIVE RAM snapshots.");
        return -EINVAL;
    }

    int is_manual_slot = (strcmp(target_snap.kind, "manual") == 0);
    if (!is_manual_slot) {
        pid_t game_pid = 0;
        const char *method = "none";
        if (is_game_running(&game_pid, &method) && !force) {
            snprintf(out_msg, out_msg_sz,
                     "Blocked: Disk Autosave cannot be restored while PPSA38500 is running (%s). Close GTA VI or enable Unsafe Override in Settings.",
                     method);
            return -EBUSY;
        }
    }

    int slot_idx = slot_index_from_name(target_snap.slot);
    if (slot_idx < 0) {
        snprintf(out_msg, out_msg_sz, "Invalid target slot in snapshot metadata");
        return -EINVAL;
    }

    char snap_path[512];
    snap_file_path_for(target_snap.kind, target_snap.id, snap_path, sizeof(snap_path));
    struct stat snap_st;
    if (stat(snap_path, &snap_st) != 0) {
        snprintf(out_msg, out_msg_sz, "Snapshot file missing on disk");
        return -ENOENT;
    }

    char target_path[256];
    slot_target_path(target_snap.slot, target_path, sizeof(target_path));

    struct stat cur_st;
    if (stat(target_path, &cur_st) == 0) {
        uint64_t u_size = 0, u_hash = 0;
        int urc = copy_file_atomic(target_path, UNDO_FILE, &u_size, &u_hash);
        if (urc != 0) {
            snprintf(out_msg, out_msg_sz,
                     "Aborted: failed to create mandatory pre-restore undo copy (errno %d)", -urc);
            return urc;
        }
        g_undo.available = 1;
        g_undo.timestamp = (int64_t)time(NULL);
        g_undo.size = u_size;
        g_undo.hash = u_hash;
        snprintf(g_undo.target_slot, sizeof(g_undo.target_slot), "%s", target_snap.slot);
        snprintf(g_undo.from_id, sizeof(g_undo.from_id), "%s", target_snap.id);
        snprintf(g_undo.from_label, sizeof(g_undo.from_label), "%s", target_snap.label);
        save_undo_meta_locked();
    }

    uint64_t r_size = 0, r_hash = 0;
    int rc = restore_file_in_place(snap_path, target_path, &r_size, &r_hash);
    if (rc != 0) {
        snprintf(out_msg, out_msg_sz, "Restore failed while writing %s (errno %d)",
                 target_snap.slot, -rc);
        return rc;
    }

    refresh_slot_watcher_after_restore_locked(slot_idx, r_hash);

    char sz_str[32];
    format_bytes(r_size, sz_str, sizeof(sz_str));
    const char *disp = target_snap.label[0] ? target_snap.label : target_snap.id;
    set_last_event_locked("Restored %s -> %s (%s, 0600)", disp, target_snap.slot, sz_str);
    snprintf(out_msg, out_msg_sz,
             "Restored %s -> %s (%s, mode 0600).%s",
             disp, target_snap.slot, sz_str,
             is_manual_slot ? " Open Pause -> Load Game." : " Pre-restore undo saved.");

    ps5_notify_always("GTA6 Rewind: Restored %s -> %s", disp, target_snap.slot);
    return 0;
}

static int undo_last_restore_locked(int force, char *out_msg, size_t out_msg_sz) {
    struct stat ust;
    if (!g_undo.available || stat(UNDO_FILE, &ust) != 0) {
        g_undo.available = 0;
        snprintf(out_msg, out_msg_sz, "No pre-restore undo copy available");
        return -ENOENT;
    }

    const char *slot = g_undo.target_slot[0] ? g_undo.target_slot : AUTO_SLOT_NAME;
    int slot_idx = slot_index_from_name(slot);
    if (slot_idx < 0) {
        snprintf(out_msg, out_msg_sz, "Invalid target slot in undo metadata");
        return -EINVAL;
    }

    /* Manual slots (slot_idx >= 1) allow live undo while running; autosave (0) requires stopped or force */
    if (slot_idx == 0) {
        pid_t game_pid = 0;
        const char *method = "none";
        if (is_game_running(&game_pid, &method) && !force) {
            snprintf(out_msg, out_msg_sz,
                     "Blocked: Disk Autosave undo requires PPSA38500 stopped (%s) or Unsafe Override.",
                     method);
            return -EBUSY;
        }
    }

    char target_path[256];
    slot_target_path(slot, target_path, sizeof(target_path));

    uint64_t r_size = 0, r_hash = 0;
    int rc = restore_file_in_place(UNDO_FILE, target_path, &r_size, &r_hash);
    if (rc != 0) {
        snprintf(out_msg, out_msg_sz, "Undo failed while writing %s (errno %d)", slot, -rc);
        return rc;
    }

    refresh_slot_watcher_after_restore_locked(slot_idx, r_hash);

    char sz_str[32];
    format_bytes(r_size, sz_str, sizeof(sz_str));
    set_last_event_locked("Undid restore -> %s (%s, 0600)", slot, sz_str);
    snprintf(out_msg, out_msg_sz,
             "Undo complete: restored pre-restore copy -> %s (%s, mode 0600).",
             slot, sz_str);

    ps5_notify_always("GTA6 Rewind: Undid restore -> %s (%s)", slot, sz_str);
    return 0;
}

static int fix_autosave_perms_locked(char *out_msg, size_t out_msg_sz) {
    pid_t game_pid = 0;
    const char *method = "none";
    if (is_game_running(&game_pid, &method)) {
        snprintf(out_msg, out_msg_sz,
                 "Blocked: PPSA38500 is running (%s). Close GTA VI before fixing permissions.",
                 method);
        return -EBUSY;
    }

    struct stat st;
    if (stat(TARGET_SAVE_PATH, &st) != 0) {
        snprintf(out_msg, out_msg_sz, "Autosave file not found");
        return -ENOENT;
    }

    if (chmod(TARGET_SAVE_PATH, 0600) != 0) {
        int err = errno;
        snprintf(out_msg, out_msg_sz, "chmod 0600 failed (errno %d)", err);
        return -err;
    }

    if (stat(TARGET_SAVE_PATH, &st) == 0) {
        g_watcher.slots[0].mode = (uint32_t)(st.st_mode & 07777);
    }

    set_last_event_locked("Fixed %s permissions to 0600", AUTO_SLOT_NAME);
    snprintf(out_msg, out_msg_sz, "Set %s permissions to 0600", AUTO_SLOT_NAME);
    ps5_notify_always("GTA6 Rewind: Fixed %s mode to 0600", AUTO_SLOT_NAME);
    return 0;
}

static int prune_unpinned_locked(char *out_msg, size_t out_msg_sz, size_t *out_deleted, uint64_t *out_freed) {
    storage_stats_t st = calc_storage_locked();
    size_t deleted = 0;
    uint64_t freed = 0;

    if (st.total_bytes <= PRUNE_TARGET_BYTES) {
        if (out_deleted) *out_deleted = 0;
        if (out_freed) *out_freed = 0;
        char tot_str[32];
        format_bytes(st.total_bytes, tot_str, sizeof(tot_str));
        snprintf(out_msg, out_msg_sz, "Already under 750 MB (%s used); nothing pruned.", tot_str);
        return 0;
    }

    while (st.total_bytes > PRUNE_TARGET_BYTES) {
        int victim = -1;
        for (int i = (int)g_snap_count - 1; i >= 0; i--) {
            if (!g_snaps[i].pinned) {
                victim = i;
                break;
            }
        }
        if (victim < 0) break;

        char fpath[512];
        snap_file_path_for(g_snaps[victim].kind, g_snaps[victim].id, fpath, sizeof(fpath));
        uint64_t sz = g_snaps[victim].size;
        unlink(fpath);

        if (st.total_bytes >= sz) st.total_bytes -= sz;
        else st.total_bytes = 0;
        freed += sz;
        deleted++;

        if ((size_t)victim + 1 < g_snap_count) {
            memmove(&g_snaps[victim], &g_snaps[victim + 1],
                    (g_snap_count - (size_t)victim - 1) * sizeof(snapshot_t));
        }
        g_snap_count--;
    }

    if (deleted > 0) save_snapshots_locked();

    st = calc_storage_locked();
    if (st.total_bytes < STORAGE_WARN_BYTES) {
        g_watcher.over_limit_notified = 0;
        g_watcher.last_notified_bytes = 0;
    }

    if (out_deleted) *out_deleted = deleted;
    if (out_freed) *out_freed = freed;

    char freed_str[32], tot_str[32];
    format_bytes(freed, freed_str, sizeof(freed_str));
    format_bytes(st.total_bytes, tot_str, sizeof(tot_str));

    if (deleted == 0) {
        snprintf(out_msg, out_msg_sz,
                 "No unpinned snapshots to prune (%s used by pinned/undo).", tot_str);
    } else if (st.total_bytes > PRUNE_TARGET_BYTES) {
        snprintf(out_msg, out_msg_sz,
                 "Pruned %zu unpinned (%s freed). Remaining %s is pinned/undo.",
                 deleted, freed_str, tot_str);
    } else {
        snprintf(out_msg, out_msg_sz,
                 "Pruned %zu unpinned snapshots (%s freed, now %s).",
                 deleted, freed_str, tot_str);
    }

    set_last_event_locked("Pruned %zu unpinned (%s freed)", deleted, freed_str);
    ps5_notify_always("GTA6 Rewind: Pruned %zu snapshots (%s freed)", deleted, freed_str);
    return 0;
}

/* -------------------------------------------------------------------------
 * mdbg Helpers + Automatic Live Mid-Session RAM Watcher (PPSA38500)
 * ------------------------------------------------------------------------- */

static int mdbg_copyout_chunked(pid_t pid, uint64_t addr, uint8_t *dst, size_t len, int *out_errno) {
    size_t done = 0;
    while (done < len) {
        size_t step = len - done;
        if (step > RAM_SCAN_CHUNK) step = RAM_SCAN_CHUNK;
        errno = 0;
        int rc = mdbg_copyout(pid, (intptr_t)(addr + done), dst + done, step);
        if (rc != 0) {
            if (out_errno) *out_errno = errno;
            return rc;
        }
        done += step;
    }
    if (out_errno) *out_errno = 0;
    return 0;
}

/* -------------------------------------------------------------------------
 * Non-Stopping Page-Table Walk + Kernel DMAP Writer (Zero ptrace / Zero Freeze)
 * ------------------------------------------------------------------------- */

typedef struct {
    pid_t    pid;
    uint64_t proc_kaddr;
    uint64_t vmspace_kaddr;
    uint64_t pmap_kaddr;
    uint64_t pm_pml4;
    uint64_t pm_cr3;
    uint64_t dmap_base;
    uint32_t pmap_pair_off;
} ptwalk_ctx_t;

typedef struct {
    int      ok;
    int      match;
    uint64_t cr3;
    uint64_t dmap_base;
    uint32_t pmap_off;
    uint64_t slot0_va;
    uint64_t slot0_pa;
    size_t   slot0_page_rem;
    uint64_t slot1_va;
    uint64_t slot1_pa;
    size_t   slot1_page_rem;
    uint8_t  dmap0_head[8];
    uint8_t  mdbg0_head[8];
    uint8_t  dmap1_head[8];
    uint8_t  mdbg1_head[8];
    int      mismatch_slot;
    char     step[64];
    char     detail[256];
} dmap_proof_t;

static bool is_valid_pml4_pair(uint64_t v_pml4, uint64_t p_cr3) {
    if (p_cr3 == 0 || (p_cr3 & 0xFFFULL) != 0 || p_cr3 >= 0x10000000000ULL) return false;
    if ((v_pml4 >> 48) != 0xFFFFULL || (v_pml4 & 0xFFFULL) != 0) return false;
    if (v_pml4 <= p_cr3) return false;
    uint64_t dmap = v_pml4 - p_cr3;
    if ((dmap >> 48) != 0xFFFFULL || (dmap & 0x3FFFFFFFULL) != 0) return false;
    return true;
}

static int ptwalk_resolve_proc_ctx(pid_t pid, ptwalk_ctx_t *ctx, const char **out_step) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->pid = pid;
    if (out_step) *out_step = "ok";

    if (KERNEL_OFFSET_PROC_P_VMSPACE == 0 || KERNEL_OFFSET_VMSPACE_VM_PMAP == 0) {
        if (out_step) *out_step = "sdk_offsets_zero";
        return -1;
    }

    intptr_t proc = kernel_get_proc(pid);
    if (!proc) {
        if (out_step) *out_step = "kernel_get_proc";
        return -1;
    }
    ctx->proc_kaddr = (uint64_t)proc;

    uint64_t vmspace = 0;
    if (kernel_copyout(proc + KERNEL_OFFSET_PROC_P_VMSPACE, &vmspace, sizeof(vmspace)) != 0 ||
        (vmspace >> 48) != 0xFFFFULL) {
        if (out_step) *out_step = "read_p_vmspace";
        return -1;
    }
    ctx->vmspace_kaddr = vmspace;
    ctx->pmap_kaddr = vmspace + (uint64_t)KERNEL_OFFSET_VMSPACE_VM_PMAP;

    /* Primary SDK-verified offset (+0x20 pm_pml4, +0x28 pm_cr3) */
    uint64_t pair[2] = {0, 0};
    if (kernel_copyout((intptr_t)(ctx->pmap_kaddr + 0x20ULL), pair, sizeof(pair)) == 0 &&
        is_valid_pml4_pair(pair[0], pair[1])) {
        ctx->pm_pml4 = pair[0];
        ctx->pm_cr3 = pair[1];
        ctx->dmap_base = pair[0] - pair[1];
        ctx->pmap_pair_off = 0x20U;
        return 0;
    }

    /* Safe runtime probe fallback inside vm_pmap [+0x00..+0x80] */
    for (uint32_t off = 0; off <= 0x80U; off += 8U) {
        if (off == 0x20U) continue;
        pair[0] = 0;
        pair[1] = 0;
        if (kernel_copyout((intptr_t)(ctx->pmap_kaddr + (uint64_t)off), pair, sizeof(pair)) == 0 &&
            is_valid_pml4_pair(pair[0], pair[1])) {
            ctx->pm_pml4 = pair[0];
            ctx->pm_cr3 = pair[1];
            ctx->dmap_base = pair[0] - pair[1];
            ctx->pmap_pair_off = off;
            return 0;
        }
    }

    if (out_step) *out_step = "probe_pm_cr3_failed";
    return -1;
}

static int ptwalk_vaddr_to_paddr_ctx(const ptwalk_ctx_t *ctx,
                                     uint64_t vaddr,
                                     uint64_t *paddr_out,
                                     size_t *page_rem_out,
                                     const char **out_step) {
    if (paddr_out) *paddr_out = 0;
    if (page_rem_out) *page_rem_out = 0;
    if (out_step) *out_step = "ok";

    uint64_t pml4_idx = (vaddr >> 39) & 0x1FFULL;
    uint64_t pdpt_idx = (vaddr >> 30) & 0x1FFULL;
    uint64_t pd_idx   = (vaddr >> 21) & 0x1FFULL;
    uint64_t pt_idx   = (vaddr >> 12) & 0x1FFULL;
    uint64_t page_off = vaddr & 0xFFFULL;

    /* Level 4: PML4E */
    uint64_t pml4e = 0;
    uint64_t pml4_pa = (ctx->pm_cr3 & PTE_ADDR_MASK) + pml4_idx * 8ULL;
    if (kernel_copyout((intptr_t)(ctx->dmap_base + pml4_pa), &pml4e, sizeof(pml4e)) != 0) {
        if (out_step) *out_step = "read_pml4e";
        return -1;
    }
    if ((pml4e & PTE_PRESENT) == 0) {
        if (out_step) *out_step = "pml4e_not_present";
        return -1;
    }

    /* Level 3: PDPTE */
    uint64_t pdpte = 0;
    uint64_t pdpt_pa = (pml4e & PTE_ADDR_MASK) + pdpt_idx * 8ULL;
    if (kernel_copyout((intptr_t)(ctx->dmap_base + pdpt_pa), &pdpte, sizeof(pdpte)) != 0) {
        if (out_step) *out_step = "read_pdpte";
        return -1;
    }
    if ((pdpte & PTE_PRESENT) == 0) {
        if (out_step) *out_step = "pdpte_not_present";
        return -1;
    }
    if ((pdpte & PTE_PS) != 0) {
        uint64_t off_1g = vaddr & 0x3FFFFFFFULL;
        if (paddr_out) *paddr_out = (pdpte & PTE_1G_ADDR_MASK) | off_1g;
        if (page_rem_out) *page_rem_out = (size_t)(0x40000000ULL - off_1g);
        return 0;
    }

    /* Level 2: PDE */
    uint64_t pde = 0;
    uint64_t pd_pa = (pdpte & PTE_ADDR_MASK) + pd_idx * 8ULL;
    if (kernel_copyout((intptr_t)(ctx->dmap_base + pd_pa), &pde, sizeof(pde)) != 0) {
        if (out_step) *out_step = "read_pde";
        return -1;
    }
    if ((pde & PTE_PRESENT) == 0) {
        if (out_step) *out_step = "pde_not_present";
        return -1;
    }
    if ((pde & PTE_PS) != 0) {
        uint64_t off_2m = vaddr & 0x1FFFFFULL;
        if (paddr_out) *paddr_out = (pde & PTE_2M_ADDR_MASK) | off_2m;
        if (page_rem_out) *page_rem_out = (size_t)(0x200000ULL - off_2m);
        return 0;
    }

    /* Level 1: PTE (4 KB page) */
    uint64_t pte = 0;
    uint64_t pt_pa = (pde & PTE_ADDR_MASK) + pt_idx * 8ULL;
    if (kernel_copyout((intptr_t)(ctx->dmap_base + pt_pa), &pte, sizeof(pte)) != 0) {
        if (out_step) *out_step = "read_pte";
        return -1;
    }
    if ((pte & PTE_PRESENT) == 0) {
        if (out_step) *out_step = "pte_not_present";
        return -1;
    }

    if (paddr_out) *paddr_out = (pte & PTE_ADDR_MASK) | page_off;
    if (page_rem_out) *page_rem_out = (size_t)(0x1000ULL - page_off);
    return 0;
}

static int ptwalk_vaddr_to_paddr(pid_t pid, uint64_t vaddr, uint64_t *paddr_out, size_t *page_rem_out) {
    ptwalk_ctx_t ctx;
    if (ptwalk_resolve_proc_ctx(pid, &ctx, NULL) != 0) return -1;
    return ptwalk_vaddr_to_paddr_ctx(&ctx, vaddr, paddr_out, page_rem_out, NULL);
}

/*
 * Mandatory Pre-Write Proof Check (also powers read-only GET /api/ram-dmap-test):
 * Translates page 0 of slot 0 and slot 1, reads 64 bytes from dmap_base + pa
 * via kernel_copyout, and compares byte-for-byte against mdbg_copyout buffers
 * (verifying "ASAV" magic on both).
 */
static int ptwalk_verify_slots(pid_t pid,
                               const uint64_t addrs[2],
                               const uint8_t *ref_bufs[2],
                               ptwalk_ctx_t *out_ctx,
                               dmap_proof_t *proof) {
    memset(proof, 0, sizeof(*proof));
    proof->slot0_va = addrs[0];
    proof->slot1_va = addrs[1];
    proof->mismatch_slot = -1;
    memcpy(proof->mdbg0_head, ref_bufs[0], 8);
    memcpy(proof->mdbg1_head, ref_bufs[1], 8);

    ptwalk_ctx_t ctx;
    const char *step = "ok";
    if (ptwalk_resolve_proc_ctx(pid, &ctx, &step) != 0) {
        snprintf(proof->step, sizeof(proof->step), "%s", step);
        snprintf(proof->detail, sizeof(proof->detail),
                 "Failed to resolve proc/vmspace/pmap for PID %d at %s", (int)pid, step);
        return -1;
    }

    proof->cr3 = ctx.pm_cr3;
    proof->dmap_base = ctx.dmap_base;
    proof->pmap_off = ctx.pmap_pair_off;
    if (out_ctx) *out_ctx = ctx;

    /* Slot 0 translate + 64-byte DMAP read */
    if (ptwalk_vaddr_to_paddr_ctx(&ctx, addrs[0], &proof->slot0_pa, &proof->slot0_page_rem, &step) != 0) {
        snprintf(proof->step, sizeof(proof->step), "slot0_%s", step);
        snprintf(proof->detail, sizeof(proof->detail),
                 "Slot 0 VA 0x%016" PRIx64 " translation failed at %s", addrs[0], step);
        return -1;
    }
    uint8_t dmap64_0[64];
    memset(dmap64_0, 0, sizeof(dmap64_0));
    if (kernel_copyout((intptr_t)(ctx.dmap_base + proof->slot0_pa), dmap64_0, sizeof(dmap64_0)) != 0) {
        snprintf(proof->step, sizeof(proof->step), "slot0_dmap_read");
        snprintf(proof->detail, sizeof(proof->detail),
                 "kernel_copyout failed at dmap+pa 0x%016" PRIx64, ctx.dmap_base + proof->slot0_pa);
        return -1;
    }
    memcpy(proof->dmap0_head, dmap64_0, 8);

    /* Slot 1 translate + 64-byte DMAP read */
    if (ptwalk_vaddr_to_paddr_ctx(&ctx, addrs[1], &proof->slot1_pa, &proof->slot1_page_rem, &step) != 0) {
        snprintf(proof->step, sizeof(proof->step), "slot1_%s", step);
        snprintf(proof->detail, sizeof(proof->detail),
                 "Slot 1 VA 0x%016" PRIx64 " translation failed at %s", addrs[1], step);
        return -1;
    }
    uint8_t dmap64_1[64];
    memset(dmap64_1, 0, sizeof(dmap64_1));
    if (kernel_copyout((intptr_t)(ctx.dmap_base + proof->slot1_pa), dmap64_1, sizeof(dmap64_1)) != 0) {
        snprintf(proof->step, sizeof(proof->step), "slot1_dmap_read");
        snprintf(proof->detail, sizeof(proof->detail),
                 "kernel_copyout failed at dmap+pa 0x%016" PRIx64, ctx.dmap_base + proof->slot1_pa);
        return -1;
    }
    memcpy(proof->dmap1_head, dmap64_1, 8);

    int ok0 = (memcmp(dmap64_0, "ASAV", 4) == 0 && memcmp(dmap64_0, ref_bufs[0], 64) == 0);
    int ok1 = (memcmp(dmap64_1, "ASAV", 4) == 0 && memcmp(dmap64_1, ref_bufs[1], 64) == 0);

    if (!ok0 || !ok1) {
        proof->ok = 0;
        proof->match = 0;
        proof->mismatch_slot = !ok0 ? 0 : 1;
        snprintf(proof->step, sizeof(proof->step), !ok0 ? "proof_mismatch_slot0" : "proof_mismatch_slot1");
        snprintf(proof->detail, sizeof(proof->detail),
                 "64-byte DMAP vs mdbg_copyout mismatch on slot %d (aborted with zero writes)",
                 proof->mismatch_slot);
        return -1;
    }

    proof->ok = 1;
    proof->match = 1;
    snprintf(proof->step, sizeof(proof->step), "ok");
    snprintf(proof->detail, sizeof(proof->detail),
             "Both 0x204000 ASAV slots verified 64/64 bytes via DMAP (pmap+0x%x, rem0=0x%zx, rem1=0x%zx)",
             ctx.pmap_pair_off, proof->slot0_page_rem, proof->slot1_page_rem);
    return 0;
}

/*
 * Write both 0x204000 RAM slots page-by-page via DMAP (kernel_copyin).
 * If ref_bufs != NULL, runs mandatory 64-byte pre-write proof check first and
 * aborts with zero writes on any mismatch.
 */
static int ptwalk_dmap_write_ram(pid_t pid,
                                 const uint64_t addrs[2],
                                 const uint8_t *write_bufs[2],
                                 const uint8_t *ref_bufs[2],
                                 size_t len,
                                 dmap_proof_t *proof_out,
                                 const char **out_step,
                                 int *out_errno) {
    if (out_step) *out_step = "ok";
    if (out_errno) *out_errno = 0;

    /* Pre-validate PID is still PPSA38500 and "ASAV" still sits at both VAs */
    if (!is_pid_ppsa38500(pid)) {
        if (out_step) *out_step = "prevalidate_pid_changed";
        if (out_errno) *out_errno = ESRCH;
        return -2;
    }
    for (int s = 0; s < 2; s++) {
        uint8_t magic[4] = {0, 0, 0, 0};
        errno = 0;
        if (mdbg_copyout(pid, (intptr_t)addrs[s], magic, sizeof(magic)) != 0 ||
            memcmp(magic, "ASAV", 4) != 0) {
            if (out_step) *out_step = (s == 0) ? "prevalidate_asav_slot0" : "prevalidate_asav_slot1";
            if (out_errno) *out_errno = errno ? errno : EFAULT;
            return -2;
        }
    }

    ptwalk_ctx_t ctx;
    dmap_proof_t local_proof;
    dmap_proof_t *proof = proof_out ? proof_out : &local_proof;

    if (ref_bufs != NULL) {
        if (ptwalk_verify_slots(pid, addrs, ref_bufs, &ctx, proof) != 0) {
            if (out_step) *out_step = proof->step;
            if (out_errno) *out_errno = EFAULT;
            return -2; /* proof check failed — zero bytes written */
        }
    } else {
        const char *rstep = "ok";
        if (ptwalk_resolve_proc_ctx(pid, &ctx, &rstep) != 0) {
            if (out_step) *out_step = rstep;
            if (out_errno) *out_errno = EFAULT;
            return -1;
        }
    }

    /* Reference ptwalk_vaddr_to_paddr to keep standalone API verified/callable */
    (void)ptwalk_vaddr_to_paddr;

    for (int s = 0; s < 2; s++) {
        size_t off = 0;
        while (off < len) {
            uint64_t pa = 0;
            size_t page_rem = 0;
            const char *tstep = "ok";
            if (ptwalk_vaddr_to_paddr_ctx(&ctx, addrs[s] + off, &pa, &page_rem, &tstep) != 0 || page_rem == 0) {
                if (out_step) *out_step = (s == 0) ? "ptwalk_slot0" : "ptwalk_slot1";
                if (out_errno) *out_errno = EFAULT;
                return -1;
            }
            size_t chunk = len - off;
            if (chunk > page_rem) chunk = page_rem;
            if (chunk > RAM_INJECT_CHUNK) chunk = RAM_INJECT_CHUNK;

            errno = 0;
            int rc = kernel_copyin(write_bufs[s] + off, (intptr_t)(ctx.dmap_base + pa), chunk);
            if (rc != 0) {
                if (out_step) *out_step = (s == 0) ? "dmap_copyin_slot0" : "dmap_copyin_slot1";
                if (out_errno) *out_errno = errno ? errno : EIO;
                return rc;
            }
            off += chunk;
        }
    }

    return 0;
}

static void sb_append_dmap_proof_json(strbuf_t *sb, const dmap_proof_t *p) {
    char d0[17], m0[17], d1[17], m1[17];
    bytes_to_hex(p->dmap0_head, 8, d0, sizeof(d0));
    bytes_to_hex(p->mdbg0_head, 8, m0, sizeof(m0));
    bytes_to_hex(p->dmap1_head, 8, d1, sizeof(d1));
    bytes_to_hex(p->mdbg1_head, 8, m1, sizeof(m1));

    sb_appendf(sb,
               "\"cr3\":\"0x%016" PRIx64 "\",\"dmap_base\":\"0x%016" PRIx64 "\","
               "\"pmap_off\":\"0x%x\","
               "\"slot0_va\":\"0x%016" PRIx64 "\",\"slot0_pa\":\"0x%016" PRIx64 "\","
               "\"slot0_page_rem\":%zu,\"slot0_dmap8\":\"%s\",\"slot0_mdbg8\":\"%s\","
               "\"slot1_va\":\"0x%016" PRIx64 "\",\"slot1_pa\":\"0x%016" PRIx64 "\","
               "\"slot1_page_rem\":%zu,\"slot1_dmap8\":\"%s\",\"slot1_mdbg8\":\"%s\","
               "\"match\":%s,\"detail\":",
               p->cr3, p->dmap_base, p->pmap_off,
               p->slot0_va, p->slot0_pa, p->slot0_page_rem, d0, m0,
               p->slot1_va, p->slot1_pa, p->slot1_page_rem, d1, m1,
               p->match ? "true" : "false");
    sb_append_json_str(sb, p->detail);
}

static size_t discover_ram_watch_slots_locked(pid_t pid) {
    g_ram_watch.locked_pid = pid;
    g_ram_watch.slot_count = 0;
    g_ram_watch.need_rediscover = 0;
    g_ram_watch.last_err = 0;
    memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));

    if (pid <= 0) return 0;

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)pid };
    size_t vm_size = 0;
    if (sysctl(mib, 4, NULL, &vm_size, NULL, 0) != 0 || vm_size == 0) {
        g_ram_watch.last_err = errno;
        return 0;
    }

    vm_size += vm_size / 4 + 16384;
    uint8_t *vm_buf = (uint8_t *)malloc(vm_size);
    if (!vm_buf) {
        g_ram_watch.last_err = ENOMEM;
        return 0;
    }

    if (sysctl(mib, 4, vm_buf, &vm_size, NULL, 0) != 0) {
        g_ram_watch.last_err = errno;
        free(vm_buf);
        return 0;
    }

    size_t off = 0;
    while (off + offsetof(struct kinfo_vmentry, kve_path) <= vm_size &&
           g_ram_watch.slot_count < RAM_WATCH_MAX_SLOTS) {
        struct kinfo_vmentry *kve = (struct kinfo_vmentry *)(vm_buf + off);
        if (kve->kve_structsize <= 0) break;
        if (off + (size_t)kve->kve_structsize > vm_size) break;

        if ((kve->kve_protection & (KVME_PROT_READ | KVME_PROT_WRITE)) ==
            (KVME_PROT_READ | KVME_PROT_WRITE) &&
            kve->kve_end > kve->kve_start) {
            uint64_t rsize = kve->kve_end - kve->kve_start;
            if (rsize >= RAM_WATCH_MIN_SIZE && rsize <= RAM_WATCH_MAX_SIZE) {
                uint8_t hdr[256];
                if (mdbg_copyout(pid, (intptr_t)kve->kve_start, hdr, sizeof(hdr)) == 0 &&
                    memcmp(hdr, "ASAV", 4) == 0) {
                    ram_watch_slot_t *slot = &g_ram_watch.slots[g_ram_watch.slot_count++];
                    slot->addr = kve->kve_start;
                    slot->region_size = rsize;
                    parse_asav_header(hdr, sizeof(hdr),
                                      &slot->last_save_ts,
                                      slot->last_game_title,
                                      sizeof(slot->last_game_title));
                }
            }
        }
        off += (size_t)kve->kve_structsize;
    }

    free(vm_buf);
    return g_ram_watch.slot_count;
}

/*
 * Rest Mode & PID/Mapping Pre-Validation (caller MUST hold g_ram_io_mutex):
 * Verifies cached PID is still PPSA38500 and "ASAV" sits at both cached VAs via mdbg_copyout.
 * If the process restarted or resumed from Rest Mode with shifted mappings, clears stale slot
 * addresses and automatically triggers a fresh RAM scan before returning.
 */
static int validate_and_ensure_ram_slots_io_locked(pid_t *out_pid,
                                                   uint64_t out_addrs[2],
                                                   uint8_t out_hdr0[64],
                                                   uint8_t out_hdr1[64],
                                                   int *out_rediscovered,
                                                   char *err_buf,
                                                   size_t err_sz) {
    if (out_pid) *out_pid = 0;
    if (out_addrs) { out_addrs[0] = 0; out_addrs[1] = 0; }
    if (out_rediscovered) *out_rediscovered = 0;
    if (err_buf && err_sz > 0) err_buf[0] = '\0';

    pid_t fresh_pid = 0;
    pid_t shell_pid = 0;
    find_probe_target_pids(&fresh_pid, &shell_pid);

    if (fresh_pid <= 0 || (shell_pid > 0 && fresh_pid == shell_pid) || !is_pid_ppsa38500(fresh_pid)) {
        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.locked_pid = 0;
        g_ram_watch.slot_count = 0;
        g_ram_watch.need_rediscover = 1;
        memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));
        pthread_mutex_unlock(&g_ram_mutex);
        if (err_buf && err_sz > 0) {
            snprintf(err_buf, err_sz, "PPSA38500 process PID not active or changed.");
        }
        return -1;
    }

    pid_t cached_pid = 0;
    size_t cached_count = 0;
    int need_redisc = 0;
    uint64_t a0 = 0, a1 = 0, s0 = 0, s1 = 0;

    pthread_mutex_lock(&g_ram_mutex);
    cached_pid = g_ram_watch.locked_pid;
    cached_count = g_ram_watch.slot_count;
    need_redisc = g_ram_watch.need_rediscover;
    if (cached_count >= 2) {
        a0 = g_ram_watch.slots[0].addr; s0 = g_ram_watch.slots[0].region_size;
        a1 = g_ram_watch.slots[1].addr; s1 = g_ram_watch.slots[1].region_size;
    }
    pthread_mutex_unlock(&g_ram_mutex);

    uint8_t h0[64], h1[64];
    int valid_cached = 0;
    if (!need_redisc && cached_pid == fresh_pid && cached_count == 2 &&
        s0 == RAM_EXACT_SLOT_SIZE && s1 == RAM_EXACT_SLOT_SIZE) {
        if (mdbg_copyout(fresh_pid, (intptr_t)a0, h0, sizeof(h0)) == 0 &&
            memcmp(h0, "ASAV", 4) == 0 &&
            mdbg_copyout(fresh_pid, (intptr_t)a1, h1, sizeof(h1)) == 0 &&
            memcmp(h1, "ASAV", 4) == 0) {
            valid_cached = 1;
        }
    }

    if (!valid_cached) {
        /* Stale PID, shifted Rest Mode mappings, or uninitialized slots: clear & rescan */
        if (out_rediscovered) *out_rediscovered = 1;
        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.locked_pid = 0;
        g_ram_watch.slot_count = 0;
        g_ram_watch.need_rediscover = 1;
        memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));
        discover_ram_watch_slots_locked(fresh_pid);
        cached_pid = g_ram_watch.locked_pid;
        cached_count = g_ram_watch.slot_count;
        if (cached_count >= 2) {
            a0 = g_ram_watch.slots[0].addr; s0 = g_ram_watch.slots[0].region_size;
            a1 = g_ram_watch.slots[1].addr; s1 = g_ram_watch.slots[1].region_size;
        } else {
            a0 = 0; a1 = 0; s0 = 0; s1 = 0;
        }
        pthread_mutex_unlock(&g_ram_mutex);

        if (cached_pid != fresh_pid || cached_count != 2 ||
            s0 != RAM_EXACT_SLOT_SIZE || s1 != RAM_EXACT_SLOT_SIZE) {
            if (err_buf && err_sz > 0) {
                snprintf(err_buf, err_sz,
                         "Fresh RAM scan after PID/mapping validation found %zu/2 valid 0x204000 ASAV slots.",
                         cached_count);
            }
            return -1;
        }

        if (mdbg_copyout(fresh_pid, (intptr_t)a0, h0, sizeof(h0)) != 0 ||
            memcmp(h0, "ASAV", 4) != 0 ||
            mdbg_copyout(fresh_pid, (intptr_t)a1, h1, sizeof(h1)) != 0 ||
            memcmp(h1, "ASAV", 4) != 0) {
            pthread_mutex_lock(&g_ram_mutex);
            g_ram_watch.slot_count = 0;
            g_ram_watch.need_rediscover = 1;
            memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));
            pthread_mutex_unlock(&g_ram_mutex);
            if (err_buf && err_sz > 0) {
                snprintf(err_buf, err_sz,
                         "ASAV header verification failed immediately after fresh RAM scan.");
            }
            return -1;
        }
    }

    if (out_pid) *out_pid = fresh_pid;
    if (out_addrs) { out_addrs[0] = a0; out_addrs[1] = a1; }
    if (out_hdr0) memcpy(out_hdr0, h0, 64);
    if (out_hdr1) memcpy(out_hdr1, h1, 64);
    return 0;
}

static void *ram_watcher_thread_fn(void *arg) {
    (void)arg;

    uint8_t *ram_buf = (uint8_t *)malloc((size_t)RAM_WATCH_MAX_SIZE);
    if (!ram_buf) return NULL;

    while (g_running) {
        pid_t gpid = 0;
        const char *method = "none";
        bool running = is_game_running(&gpid, &method);

        if (!running) {
            pthread_mutex_lock(&g_ram_io_mutex);
            pthread_mutex_lock(&g_ram_mutex);
            g_ram_watch.active = 0;
            g_ram_watch.locked_pid = 0;
            g_ram_watch.slot_count = 0;
            g_ram_watch.need_rediscover = 0;
            memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));
            pthread_mutex_unlock(&g_ram_mutex);
            pthread_mutex_unlock(&g_ram_io_mutex);

            for (int step = 0; step < 10 && g_running; step++) usleep(200000);
            continue;
        }

        if (gpid <= 0) find_probe_target_pids(&gpid, NULL);

        if (gpid <= 0) {
            pthread_mutex_lock(&g_ram_mutex);
            g_ram_watch.active = 1;
            g_ram_watch.locked_pid = 0;
            g_ram_watch.slot_count = 0;
            pthread_mutex_unlock(&g_ram_mutex);

            for (int step = 0; step < 10 && g_running; step++) usleep(200000);
            continue;
        }

        /* Serialize against ram-inject / ram-undo so watcher can never race injection */
        pthread_mutex_lock(&g_ram_io_mutex);

        ram_watch_slot_t local_slots[RAM_WATCH_MAX_SLOTS];
        size_t local_count = 0;
        int has_last_cap = 0;
        int64_t last_cap_mono = 0;
        int has_last_deb = 0;
        int64_t last_deb_ms = 0;

        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.active = 1;
        if (g_ram_watch.locked_pid != gpid || g_ram_watch.slot_count == 0 || g_ram_watch.need_rediscover) {
            discover_ram_watch_slots_locked(gpid);
        }
        local_count = g_ram_watch.slot_count;
        has_last_cap = g_ram_watch.has_last_capture_mono;
        last_cap_mono = g_ram_watch.last_capture_mono;
        has_last_deb = g_ram_watch.has_last_debounce_ms;
        last_deb_ms = g_ram_watch.last_debounce_ms;
        if (local_count > 0) {
            memcpy(local_slots, g_ram_watch.slots, local_count * sizeof(ram_watch_slot_t));
        }
        pthread_mutex_unlock(&g_ram_mutex);

        pthread_mutex_lock(&g_mutex);
        int ram_cd_sec = g_settings.ram_cooldown_sec;
        int auto_paused = g_settings.auto_capture_paused;
        pthread_mutex_unlock(&g_mutex);

        int any_pending_verify = 0;
        int need_rediscover = 0;
        int captured_any = 0;

        for (size_t i = 0; i < local_count && g_running; i++) {
            size_t rsize = (size_t)local_slots[i].region_size;
            if (rsize < RAM_WATCH_MIN_SIZE || rsize > RAM_WATCH_MAX_SIZE) {
                need_rediscover = 1;
                continue;
            }

            int rerr = 0;
            int rrc = mdbg_copyout_chunked(gpid, local_slots[i].addr, ram_buf, rsize, &rerr);
            if (rrc != 0 || memcmp(ram_buf, "ASAV", 4) != 0) {
                need_rediscover = 1;
                continue;
            }

            int64_t save_ts = 0;
            char title[MAX_TITLE_LEN + 1];
            parse_asav_header(ram_buf, rsize, &save_ts, title, sizeof(title));
            uint64_t h = xxh64_oneshot(ram_buf, rsize);

            local_slots[i].last_save_ts = save_ts;
            snprintf(local_slots[i].last_game_title, sizeof(local_slots[i].last_game_title), "%s", title);

            if (title[0]) {
                pthread_mutex_lock(&g_mutex);
                record_last_known_mission_locked(title);
                pthread_mutex_unlock(&g_mutex);
            }

            /* When auto-saves are paused, keep slot tracking live but skip automatic captures */
            if (auto_paused) {
                local_slots[i].has_last_hash = 1;
                local_slots[i].last_hash = h;
                local_slots[i].pending_verify = 0;
                continue;
            }

            if (!local_slots[i].has_last_hash) {
                pthread_mutex_lock(&g_mutex);
                int already = find_newest_ram_snap_by_hash_locked(h);
                pthread_mutex_unlock(&g_mutex);
                if (already >= 0) {
                    local_slots[i].has_last_hash = 1;
                    local_slots[i].last_hash = h;
                    local_slots[i].pending_verify = 0;
                    continue;
                }
            }

            if (local_slots[i].has_last_hash && h == local_slots[i].last_hash) {
                local_slots[i].pending_verify = 0;
            } else if (!local_slots[i].pending_verify || local_slots[i].pending_hash != h) {
                local_slots[i].pending_verify = 1;
                local_slots[i].pending_hash = h;
                any_pending_verify = 1;
            } else {
                /* 3-second cross-slot A/B debounce: suppress duplicate back-to-back A/B autosave bursts */
                int64_t now_ms = monotonic_ms();
                if (has_last_deb && (now_ms - last_deb_ms < RAM_CROSS_SLOT_DEBOUNCE_MS)) {
                    local_slots[i].has_last_hash = 1;
                    local_slots[i].last_hash = h;
                    local_slots[i].pending_verify = 0;
                    continue;
                }

                /* 2 consecutive matching checks: respect background RAM capture cooldown */
                int64_t now_m = monotonic_sec();
                if (ram_cd_sec > 0 && has_last_cap && (now_m - last_cap_mono < (int64_t)ram_cd_sec)) {
                    /* Keep pending_verify = 1 so it captures once cooldown expires */
                    continue;
                }

                char msg[256];
                int dup = 0;
                int crc = commit_ram_snapshot((int)i, 0, ram_buf, rsize, h, save_ts, title,
                                              msg, sizeof(msg), &dup, NULL);
                if (crc == 0) {
                    local_slots[i].has_last_hash = 1;
                    local_slots[i].last_hash = h;
                    local_slots[i].pending_verify = 0;
                    if (!dup) {
                        captured_any = 1;
                        has_last_cap = 1;
                        last_cap_mono = monotonic_sec();
                        has_last_deb = 1;
                        last_deb_ms = monotonic_ms();
                    }
                    /* Sync any mirror slot holding the exact same hash to avoid double capture */
                    for (size_t j = 0; j < local_count; j++) {
                        if (j != i && local_slots[j].pending_verify && local_slots[j].pending_hash == h) {
                            local_slots[j].has_last_hash = 1;
                            local_slots[j].last_hash = h;
                            local_slots[j].pending_verify = 0;
                        }
                    }
                } else {
                    local_slots[i].pending_verify = 0;
                }
            }
        }

        pthread_mutex_lock(&g_ram_mutex);
        if (need_rediscover) {
            /* Clear stale Rest Mode / shifted mappings immediately so no stale VA survives */
            g_ram_watch.slot_count = 0;
            g_ram_watch.need_rediscover = 1;
            memset(g_ram_watch.slots, 0, sizeof(g_ram_watch.slots));
        } else if (g_ram_watch.locked_pid == gpid && g_ram_watch.slot_count == local_count) {
            memcpy(g_ram_watch.slots, local_slots, local_count * sizeof(ram_watch_slot_t));
            if (captured_any) {
                g_ram_watch.has_last_capture_mono = 1;
                g_ram_watch.last_capture_mono = last_cap_mono;
                g_ram_watch.has_last_debounce_ms = 1;
                g_ram_watch.last_debounce_ms = last_deb_ms;
            }
        }
        pthread_mutex_unlock(&g_ram_mutex);

        pthread_mutex_unlock(&g_ram_io_mutex);

        int sleep_sec = any_pending_verify ? RAM_WATCH_VERIFY_SEC : RAM_WATCH_POLL_SEC;
        for (int step = 0; step < sleep_sec * 5 && g_running; step++) {
            usleep(200000);
        }
    }

    free(ram_buf);
    return NULL;
}

/* -------------------------------------------------------------------------
 * Experimental On-Demand RAM Probe (PPSA38500 & SceShellCore)
 * ------------------------------------------------------------------------- */

typedef struct {
    uint64_t start;
    uint64_t size;
    int      priority;
} vm_region_t;

static int vm_region_cmp(const void *a, const void *b) {
    const vm_region_t *ra = (const vm_region_t *)a;
    const vm_region_t *rb = (const vm_region_t *)b;
    if (ra->priority != rb->priority) return (ra->priority < rb->priority) ? -1 : 1;
    if (ra->size != rb->size) return (ra->size < rb->size) ? -1 : 1;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    return 0;
}

static void scan_pid_ram_locked(pid_t pid,
                                const char *proc_name,
                                ram_proc_diag_t *diag,
                                uint8_t *chunk_buf,
                                uint8_t *dump_buf) {
    memset(diag, 0, sizeof(*diag));
    snprintf(diag->name, sizeof(diag->name), "%s", proc_name);
    diag->pid = pid;
    diag->test_ret = -1;

    if (pid <= 0) {
        diag->vmmap_ret = -1;
        diag->vmmap_errno = ESRCH;
        return;
    }

    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, (int)pid };
    size_t vm_size = 0;
    errno = 0;
    if (sysctl(mib, 4, NULL, &vm_size, NULL, 0) != 0 || vm_size == 0) {
        diag->vmmap_ret = -1;
        diag->vmmap_errno = errno;
        return;
    }

    vm_size += vm_size / 4 + 16384;
    uint8_t *vm_buf = (uint8_t *)malloc(vm_size);
    if (!vm_buf) {
        diag->vmmap_ret = -1;
        diag->vmmap_errno = ENOMEM;
        return;
    }

    errno = 0;
    if (sysctl(mib, 4, vm_buf, &vm_size, NULL, 0) != 0) {
        diag->vmmap_ret = -1;
        diag->vmmap_errno = errno;
        free(vm_buf);
        return;
    }
    diag->vmmap_ret = 0;
    diag->vmmap_errno = 0;

    vm_region_t *regions = NULL;
    size_t reg_count = 0;
    size_t reg_cap = 0;

    size_t off = 0;
    while (off + offsetof(struct kinfo_vmentry, kve_path) <= vm_size) {
        struct kinfo_vmentry *kve = (struct kinfo_vmentry *)(vm_buf + off);
        if (kve->kve_structsize <= 0) break;
        if (off + (size_t)kve->kve_structsize > vm_size) break;

        if ((kve->kve_protection & (KVME_PROT_READ | KVME_PROT_WRITE)) ==
            (KVME_PROT_READ | KVME_PROT_WRITE) &&
            kve->kve_end > kve->kve_start) {
            uint64_t rsize = kve->kve_end - kve->kve_start;
            if (rsize >= 64 && rsize <= RAM_MAX_REGION_SIZE) {
                if (!diag->test_attempted) {
                    uint8_t tbuf[64];
                    diag->test_attempted = 1;
                    diag->test_addr = kve->kve_start;
                    errno = 0;
                    diag->test_ret = mdbg_copyout(pid, (intptr_t)kve->kve_start, tbuf, sizeof(tbuf));
                    diag->test_errno = errno;
                }

                if (reg_count == reg_cap) {
                    size_t ncap = reg_cap ? reg_cap * 2 : 128;
                    vm_region_t *np = (vm_region_t *)realloc(regions, ncap * sizeof(vm_region_t));
                    if (!np) break;
                    regions = np;
                    reg_cap = ncap;
                }

                int prio = 3;
                if (rsize >= RAM_WATCH_MIN_SIZE && rsize <= RAM_WATCH_MAX_SIZE) prio = 0;
                else if (rsize >= 0x180000ULL && rsize <= 0x400000ULL) prio = 1;
                else if (rsize >= RAM_DUMP_SIZE) prio = 2;

                regions[reg_count].start = kve->kve_start;
                regions[reg_count].size = rsize;
                regions[reg_count].priority = prio;
                reg_count++;
            }
        }
        off += (size_t)kve->kve_structsize;
    }

    free(vm_buf);
    diag->rw_regions = reg_count;
    if (reg_count == 0) {
        free(regions);
        return;
    }

    qsort(regions, reg_count, sizeof(vm_region_t), vm_region_cmp);

    for (size_t r = 0; r < reg_count && g_ram_hit_count < RAM_MAX_HITS && g_running; r++) {
        uint64_t rstart = regions[r].start;
        uint64_t rsize = regions[r].size;
        uint64_t rend = rstart + rsize;

        for (uint64_t roff = 0; roff < rsize && g_ram_hit_count < RAM_MAX_HITS && g_running; roff += RAM_SCAN_CHUNK) {
            size_t to_read = RAM_SCAN_CHUNK;
            if (rsize - roff < (uint64_t)to_read) to_read = (size_t)(rsize - roff);

            if (mdbg_copyout(pid, (intptr_t)(rstart + roff), chunk_buf, to_read) != 0) continue;
            diag->bytes_scanned += (uint64_t)to_read;

            for (size_t pg = 0; pg < to_read && g_ram_hit_count < RAM_MAX_HITS; pg += RAM_PAGE_SIZE) {
                size_t avail = to_read - pg;
                if (avail < 4) break;
                size_t max_pos = RAM_ASAV_WINDOW;
                if (avail - 4 < max_pos) max_pos = avail - 4;

                const uint8_t *page_ptr = chunk_buf + pg;
                for (size_t pos = 0; pos <= max_pos; pos++) {
                    if (page_ptr[pos] == 'A' && page_ptr[pos + 1] == 'S' &&
                        page_ptr[pos + 2] == 'A' && page_ptr[pos + 3] == 'V') {
                        uint64_t hit_addr = rstart + roff + (uint64_t)pg;
                        uint64_t max_avail = rend - hit_addr;
                        size_t dlen = (max_avail < (uint64_t)RAM_DUMP_SIZE)
                                      ? (size_t)max_avail
                                      : RAM_DUMP_SIZE;

                        int derr = 0;
                        int drc = mdbg_copyout_chunked(pid, hit_addr, dump_buf, dlen, &derr);

                        ram_hit_t *hit = &g_ram_hits[g_ram_hit_count];
                        memset(hit, 0, sizeof(*hit));
                        hit->index = (int)g_ram_hit_count;
                        hit->pid = pid;
                        snprintf(hit->proc_name, sizeof(hit->proc_name), "%s", proc_name);
                        hit->addr = hit_addr;
                        hit->asav_offset = (uint32_t)pos;
                        hit->region_start = rstart;
                        hit->region_size = rsize;
                        hit->read_len = dlen;
                        hit->changed = 0;
                        hit->last_ret = drc;
                        hit->last_errno = derr;

                        if (drc == 0) {
                            hit->hash = xxh64_oneshot(dump_buf, dlen);
                            hit->prev_hash = hit->hash;
                            size_t plen = (dlen < 64) ? dlen : 64;
                            memcpy(hit->preview, dump_buf, plen);
                        } else {
                            size_t plen = (avail < 64) ? avail : 64;
                            memcpy(hit->preview, page_ptr, plen);
                            hit->hash = xxh64_oneshot(page_ptr, plen);
                            hit->prev_hash = hit->hash;
                        }

                        g_ram_hit_count++;
                        diag->hits_found++;
                        break;
                    }
                }
            }
        }
    }

    free(regions);
}

static void sb_append_ram_hits_json(strbuf_t *sb) {
    sb_append_str(sb, "[");
    for (size_t i = 0; i < g_ram_hit_count; i++) {
        const ram_hit_t *h = &g_ram_hits[i];
        char preview_hex[129];
        bytes_to_hex(h->preview, 64, preview_hex, sizeof(preview_hex));
        if (i > 0) sb_append_mem(sb, ",", 1);
        sb_appendf(sb, "{\"index\":%d,\"pid\":%d,\"proc_name\":", h->index, (int)h->pid);
        sb_append_json_str(sb, h->proc_name);
        sb_appendf(sb,
                   ",\"addr_hex\":\"0x%016" PRIx64 "\",\"asav_offset\":%u"
                   ",\"region_size\":%" PRIu64 ",\"read_len\":%zu"
                   ",\"hash_hex\":\"%016" PRIx64 "\",\"prev_hash_hex\":\"%016" PRIx64 "\""
                   ",\"changed\":%s,\"mdbg_ret\":%d,\"mdbg_errno\":%d,\"preview_hex\":\"%s\"}",
                   h->addr, h->asav_offset, h->region_size, h->read_len,
                   h->hash, h->prev_hash,
                   h->changed ? "true" : "false",
                   h->last_ret, h->last_errno, preview_hex);
    }
    sb_append_str(sb, "]");
}

static void sb_append_proc_diag_json(strbuf_t *sb, const ram_proc_diag_t *d) {
    sb_append_str(sb, "{\"name\":");
    sb_append_json_str(sb, d->name);
    sb_appendf(sb,
               ",\"pid\":%d,\"vmmap_ret\":%d,\"vmmap_errno\":%d,\"rw_regions\":%zu"
               ",\"test_attempted\":%s,\"test_addr_hex\":\"0x%016" PRIx64 "\""
               ",\"mdbg_ret\":%d,\"mdbg_errno\":%d,\"mb_scanned\":%.2f,\"hits\":%zu}",
               (int)d->pid, d->vmmap_ret, d->vmmap_errno, d->rw_regions,
               d->test_attempted ? "true" : "false", d->test_addr,
               d->test_ret, d->test_errno,
               (double)d->bytes_scanned / (1024.0 * 1024.0), d->hits_found);
}

/* -------------------------------------------------------------------------
 * Disk Background Watcher Thread (Autosave post-exit + SARC0000..SARC0014)
 * ------------------------------------------------------------------------- */

static void poll_single_slot_locked(int slot_idx, int64_t now_mono) {
    slot_watch_t *sw = &g_watcher.slots[slot_idx];
    struct stat st;
    int stat_ok = (stat(sw->target_path, &st) == 0 && S_ISREG(st.st_mode));

    if (!stat_ok) {
        sw->exists = 0;
        sw->pending_change = 0;
        sw->mode = 0;
        return;
    }

    sw->exists = 1;
    sw->mtime_sec = (int64_t)st.st_mtim.tv_sec;
    sw->mtime_nsec = (int64_t)st.st_mtim.tv_nsec;
    sw->size = (uint64_t)st.st_size;
    sw->mode = (uint32_t)(st.st_mode & 07777);

    int settle_needed = sw->is_manual ? MANUAL_SETTLE_SECONDS : AUTO_SETTLE_SECONDS;

    int changed_from_baseline =
        !sw->has_baseline ||
        sw->baseline_mtime_sec != sw->mtime_sec ||
        sw->baseline_mtime_nsec != sw->mtime_nsec ||
        sw->baseline_size != sw->size;

    if (!changed_from_baseline) {
        sw->pending_change = 0;
        return;
    }

    if (!sw->pending_change ||
        sw->seen_mtime_sec != sw->mtime_sec ||
        sw->seen_mtime_nsec != sw->mtime_nsec ||
        sw->seen_size != sw->size) {
        sw->pending_change = 1;
        sw->seen_mtime_sec = sw->mtime_sec;
        sw->seen_mtime_nsec = sw->mtime_nsec;
        sw->seen_size = sw->size;
        sw->stable_since_mono = now_mono;
        return;
    }

    if (now_mono - sw->stable_since_mono < settle_needed) return;

    if (!sw->is_manual && g_settings.cooldown_sec > 0 && g_watcher.has_last_auto_capture_mono) {
        if (now_mono - g_watcher.last_auto_capture_mono < (int64_t)g_settings.cooldown_sec) return;
    }

    char msg[256];
    int dedup = 0;
    const char *tag = sw->is_manual ? "Live" : "Auto";
    int rc = capture_slot_snapshot_locked(slot_idx, 0, tag, &st,
                                          msg, sizeof(msg), &dedup, NULL, NULL, 0);
    if (rc == -EAGAIN) {
        sw->stable_since_mono = monotonic_sec();
        set_last_event_locked("%s still flushing; resetting settle timer", sw->slot_name);
    } else if (rc != 0) {
        sw->stable_since_mono = monotonic_sec();
        set_last_event_locked("Capture error (%s): %s", sw->slot_name, msg);
    }
}

static void *watcher_thread_fn(void *arg) {
    (void)arg;

    while (g_running) {
        pid_t gpid = 0;
        const char *method = "none";
        int cur_running = is_game_running(&gpid, &method) ? 1 : 0;
        int64_t now_mono = monotonic_sec();

        pthread_mutex_lock(&g_mutex);

        if (g_watcher.prev_game_running && !cur_running) {
            g_watcher.exit_check_pending = 1;
            g_watcher.exit_stable_since_mono = now_mono;
            g_watcher.exit_seen_valid = 0;
            g_watcher.last_save_activity_mono = 0;
            g_watcher.stale_reminder_fired = 0;
            struct stat ast;
            if (stat(TARGET_SAVE_PATH, &ast) == 0 && S_ISREG(ast.st_mode)) {
                g_watcher.exit_seen_mtime_sec = (int64_t)ast.st_mtim.tv_sec;
                g_watcher.exit_seen_mtime_nsec = (int64_t)ast.st_mtim.tv_nsec;
                g_watcher.exit_seen_size = (uint64_t)ast.st_size;
                g_watcher.exit_seen_valid = 1;
            }
            set_last_event_locked("PPSA38500 closed; settling 4s for post-exit autosave");
        } else if (cur_running) {
            int just_started = !g_watcher.prev_game_running;
            g_watcher.exit_check_pending = 0;
            if (just_started || g_watcher.last_save_activity_mono == 0) {
                g_watcher.last_save_activity_mono = now_mono;
                g_watcher.stale_reminder_fired = 0;
            }
            if (just_started && g_settings.auto_capture_paused) {
                set_last_event_locked("PPSA38500 started while auto-saves are PAUSED");
                ps5_notify_always("GTA VI Rewind: GTA VI running — auto-saves are PAUSED");
            }
        } else {
            g_watcher.last_save_activity_mono = 0;
            g_watcher.stale_reminder_fired = 0;
        }
        g_watcher.prev_game_running = cur_running;

        if (g_settings.auto_capture_paused) {
            /* Auto-saves paused: keep target stat metadata fresh but skip background DISK autosave capture */
            g_watcher.exit_check_pending = 0;
            slot_watch_t *auto_sw = &g_watcher.slots[0];
            struct stat ast;
            if (stat(TARGET_SAVE_PATH, &ast) == 0 && S_ISREG(ast.st_mode)) {
                auto_sw->exists = 1;
                auto_sw->mtime_sec = (int64_t)ast.st_mtim.tv_sec;
                auto_sw->mtime_nsec = (int64_t)ast.st_mtim.tv_nsec;
                auto_sw->size = (uint64_t)ast.st_size;
                auto_sw->mode = (uint32_t)(ast.st_mode & 07777);
                auto_sw->has_baseline = 1;
                auto_sw->baseline_mtime_sec = auto_sw->mtime_sec;
                auto_sw->baseline_mtime_nsec = auto_sw->mtime_nsec;
                auto_sw->baseline_size = auto_sw->size;
            } else {
                auto_sw->exists = 0;
                auto_sw->mode = 0;
            }
            auto_sw->pending_change = 0;
        } else if (g_watcher.exit_check_pending) {
            struct stat ast;
            if (stat(TARGET_SAVE_PATH, &ast) == 0 && S_ISREG(ast.st_mode)) {
                slot_watch_t *auto_sw = &g_watcher.slots[0];
                auto_sw->exists = 1;
                auto_sw->mtime_sec = (int64_t)ast.st_mtim.tv_sec;
                auto_sw->mtime_nsec = (int64_t)ast.st_mtim.tv_nsec;
                auto_sw->size = (uint64_t)ast.st_size;
                auto_sw->mode = (uint32_t)(ast.st_mode & 07777);

                if (!g_watcher.exit_seen_valid ||
                    g_watcher.exit_seen_mtime_sec != auto_sw->mtime_sec ||
                    g_watcher.exit_seen_mtime_nsec != auto_sw->mtime_nsec ||
                    g_watcher.exit_seen_size != auto_sw->size) {
                    g_watcher.exit_seen_mtime_sec = auto_sw->mtime_sec;
                    g_watcher.exit_seen_mtime_nsec = auto_sw->mtime_nsec;
                    g_watcher.exit_seen_size = auto_sw->size;
                    g_watcher.exit_seen_valid = 1;
                    g_watcher.exit_stable_since_mono = now_mono;
                } else if (now_mono - g_watcher.exit_stable_since_mono >= EXIT_SETTLE_SECONDS) {
                    char msg[256];
                    int dedup = 0;
                    int rc = capture_slot_snapshot_locked(0, 0, "Post-exit", &ast,
                                                          msg, sizeof(msg), &dedup, NULL, NULL, 0);
                    if (rc == -EAGAIN) {
                        g_watcher.exit_stable_since_mono = monotonic_sec();
                    } else {
                        g_watcher.exit_check_pending = 0;
                        if (rc != 0) set_last_event_locked("Post-exit autosave error: %s", msg);
                    }
                }
            } else {
                g_watcher.slots[0].exists = 0;
                if (now_mono - g_watcher.exit_stable_since_mono >= EXIT_SETTLE_SECONDS) {
                    g_watcher.exit_check_pending = 0;
                }
            }
        } else {
            poll_single_slot_locked(0, now_mono);
        }

        /* Manual slots (SLOT 00..14) always capture even when auto-saves are paused */
        for (int i = 1; i < TOTAL_SLOTS; i++) {
            poll_single_slot_locked(i, now_mono);
        }

        /* Stale save reminder (controlled by its own setting, always notifies when fired) */
        if (cur_running && g_settings.stale_reminder_min > 0 &&
            !g_watcher.stale_reminder_fired && g_watcher.last_save_activity_mono > 0) {
            int64_t elapsed_sec = now_mono - g_watcher.last_save_activity_mono;
            if (elapsed_sec >= (int64_t)g_settings.stale_reminder_min * 60LL) {
                g_watcher.stale_reminder_fired = 1;
                set_last_event_locked("Stale save reminder sent (%dm since last save)",
                                      g_settings.stale_reminder_min);
                ps5_notify_always("GTA6 Rewind: %dm since last save — quick-save Slot 6",
                                  g_settings.stale_reminder_min);
            }
        }

        /* Toggleable background auto-prune (strict no-op when auto_prune_enabled == 0) */
        auto_prune_ram_if_enabled_locked();

        pthread_mutex_unlock(&g_mutex);

        for (int step = 0; step < POLL_INTERVAL_SEC * 5 && g_running; step++) {
            usleep(200000);
        }
    }

    return NULL;
}

/* -------------------------------------------------------------------------
 * HTTP Server Helpers (Fast poll()-driven LAN send, URL decoding, JSON)
 * ------------------------------------------------------------------------- */

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void url_decode(const char *src, size_t src_len, char *dst, size_t dst_sz) {
    size_t i = 0, o = 0;
    if (dst_sz == 0) return;
    while (i < src_len && o + 1 < dst_sz) {
        if (src[i] == '+') {
            dst[o++] = ' ';
            i++;
        } else if (src[i] == '%' && i + 2 < src_len) {
            int hi = hex_val(src[i + 1]);
            int lo = hex_val(src[i + 2]);
            if (hi >= 0 && lo >= 0) {
                dst[o++] = (char)((hi << 4) | lo);
                i += 3;
            } else {
                dst[o++] = src[i++];
            }
        } else {
            dst[o++] = src[i++];
        }
    }
    dst[o] = '\0';
}

static bool form_get_param(const char *qs, const char *key, char *out, size_t out_sz) {
    if (!qs || !qs[0] || !key) return false;
    size_t klen = strlen(key);
    const char *p = qs;

    while (*p) {
        const char *amp = strchr(p, '&');
        size_t pair_len = amp ? (size_t)(amp - p) : strlen(p);
        const char *eq = (const char *)memchr(p, '=', pair_len);
        if (eq) {
            size_t nlen = (size_t)(eq - p);
            if (nlen == klen && strncmp(p, key, klen) == 0) {
                const char *v = eq + 1;
                size_t vlen = pair_len - nlen - 1;
                url_decode(v, vlen, out, out_sz);
                return true;
            }
        }
        if (!amp) break;
        p = amp + 1;
    }
    return false;
}

static bool req_get_param(const char *query, const char *body, const char *key, char *out, size_t out_sz) {
    if (body && body[0] && form_get_param(body, key, out, out_sz)) return true;
    if (query && query[0] && form_get_param(query, key, out, out_sz)) return true;
    return false;
}

/* Tight full-speed LAN send() loop using poll() on EAGAIN/EWOULDBLOCK (zero usleep) */
static int send_all_sock(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = send(fd, p, len, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                struct pollfd pfd;
                pfd.fd = fd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, 30000);
                if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    return -EPIPE;
                }
                continue;
            }
            return -errno;
        }
        if (n == 0) return -EPIPE;
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

static void stream_fd_response(int client_fd, int file_fd, uint64_t fsize,
                               const char *content_type, const char *dl_filename) {
    int nodelay = 1;
    int sndbuf = SOCK_SNDBUF_SIZE;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Disposition: attachment; filename=\"%s\"\r\n"
                        "Content-Length: %" PRIu64 "\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n"
                        "\r\n",
                        content_type, dl_filename, fsize);

    if (hlen > 0 && send_all_sock(client_fd, hdr, (size_t)hlen) == 0) {
        uint8_t *buf = (uint8_t *)malloc(COPY_BUF_SIZE);
        if (buf) {
            for (;;) {
                ssize_t r = read(file_fd, buf, COPY_BUF_SIZE);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                if (r == 0) break;
                if (send_all_sock(client_fd, buf, (size_t)r) != 0) break;
            }
            free(buf);
        }
    }
}

static void http_send_response(int fd, int status, const char *status_text,
                               const char *content_type, const char *body, size_t body_len) {
    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 %d %s\r\n"
                        "Content-Type: %s\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n"
                        "\r\n",
                        status, status_text, content_type, body_len);
    if (hlen > 0) send_all_sock(fd, hdr, (size_t)hlen);
    if (body && body_len > 0) send_all_sock(fd, body, body_len);
}

static void http_send_json_msg(int fd, int status, const char *status_text, int ok, const char *msg) {
    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":%s,\"%s\":", ok ? "true" : "false", ok ? "message" : "error");
    sb_append_json_str(&sb, msg ? msg : "");
    sb_append_str(&sb, "}");
    http_send_response(fd, status, status_text, "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

/* -------------------------------------------------------------------------
 * HTTP API Handlers
 * ------------------------------------------------------------------------- */

static void handle_api_status(int client_fd) {
    pid_t game_pid = 0;
    const char *detect_method = "none";
    bool running = is_game_running(&game_pid, &detect_method);
    int64_t now_mono = monotonic_sec();

    ram_watcher_state_t ram_copy;
    pthread_mutex_lock(&g_ram_mutex);
    ram_copy = g_ram_watch;
    pthread_mutex_unlock(&g_ram_mutex);

    if (running && game_pid <= 0 && ram_copy.locked_pid > 0) {
        game_pid = ram_copy.locked_pid;
    }

    struct stat live_st;
    int live_ok = (stat(TARGET_SAVE_PATH, &live_st) == 0 && S_ISREG(live_st.st_mode));

    strbuf_t sb;
    sb_init(&sb);

    pthread_mutex_lock(&g_mutex);

    slot_watch_t *auto_sw = &g_watcher.slots[0];
    if (live_ok) {
        auto_sw->exists = 1;
        auto_sw->size = (uint64_t)live_st.st_size;
        auto_sw->mtime_sec = (int64_t)live_st.st_mtim.tv_sec;
        auto_sw->mtime_nsec = (int64_t)live_st.st_mtim.tv_nsec;
        auto_sw->mode = (uint32_t)(live_st.st_mode & 07777);
    } else {
        auto_sw->exists = 0;
        auto_sw->mode = 0;
    }

    int active_manual_slots = 0;
    for (int i = 1; i < TOTAL_SLOTS; i++) {
        if (g_watcher.slots[i].exists) active_manual_slots++;
    }

    storage_stats_t st = calc_storage_locked();

    /* Refresh RAM undo availability from disk */
    struct stat ru0, ru1;
    int ram_undo_ok = (stat(RAM_UNDO_0_FILE, &ru0) == 0 && stat(RAM_UNDO_1_FILE, &ru1) == 0 &&
                       (uint64_t)ru0.st_size == RAM_EXACT_SLOT_SIZE &&
                       (uint64_t)ru1.st_size == RAM_EXACT_SLOT_SIZE);
    g_ram_undo.available = ram_undo_ok;

    int64_t settle_rem = 0;
    int64_t cd_rem = 0;
    const char *wstate = "Idle";

    if (g_watcher.exit_check_pending) {
        int64_t elapsed = now_mono - g_watcher.exit_stable_since_mono;
        settle_rem = (elapsed < EXIT_SETTLE_SECONDS) ? (EXIT_SETTLE_SECONDS - elapsed) : 0;
        wstate = "Post-exit settling";
    } else if (running && ram_copy.slot_count > 0) {
        wstate = "RAM locked";
    } else if (running) {
        wstate = "RAM searching";
    } else if (auto_sw->pending_change) {
        int64_t elapsed = now_mono - auto_sw->stable_since_mono;
        if (elapsed < AUTO_SETTLE_SECONDS) {
            settle_rem = AUTO_SETTLE_SECONDS - elapsed;
            wstate = "Settling";
        } else if (g_settings.cooldown_sec > 0 && g_watcher.has_last_auto_capture_mono) {
            int64_t cd_elapsed = now_mono - g_watcher.last_auto_capture_mono;
            if (cd_elapsed < (int64_t)g_settings.cooldown_sec) {
                cd_rem = (int64_t)g_settings.cooldown_sec - cd_elapsed;
                wstate = "Cooldown";
            } else {
                wstate = "Pending capture";
            }
        } else {
            wstate = "Capturing";
        }
    } else {
        for (int i = 1; i < TOTAL_SLOTS; i++) {
            if (g_watcher.slots[i].pending_change) {
                int64_t elapsed = now_mono - g_watcher.slots[i].stable_since_mono;
                settle_rem = (elapsed < MANUAL_SETTLE_SECONDS) ? (MANUAL_SETTLE_SECONDS - elapsed) : 0;
                wstate = "Slot settling";
                break;
            }
        }
    }

    char ram_label[64];
    if (running) {
        if (ram_copy.slot_count == 1) snprintf(ram_label, sizeof(ram_label), "RAM: 1 slot locked");
        else if (ram_copy.slot_count > 1) snprintf(ram_label, sizeof(ram_label), "RAM: %zu slots locked", ram_copy.slot_count);
        else snprintf(ram_label, sizeof(ram_label), "RAM: searching...");
    } else if (g_watcher.exit_check_pending) {
        snprintf(ram_label, sizeof(ram_label), "Post-exit settling (%ds)", (int)settle_rem);
    } else {
        snprintf(ram_label, sizeof(ram_label), "Idle");
    }

    char mode_octal[8];
    if (auto_sw->exists) snprintf(mode_octal, sizeof(mode_octal), "%04o", (unsigned int)(auto_sw->mode & 07777));
    else snprintf(mode_octal, sizeof(mode_octal), "----");
    int mode_ok = auto_sw->exists ? ((auto_sw->mode & 07777) == 0600) : 1;

    sb_appendf(&sb, "{\"version\":\"" APP_VERSION "\",\"game_running\":%s,\"game_pid\":%d,\"detect_method\":",
               running ? "true" : "false", (int)game_pid);
    sb_append_json_str(&sb, detect_method);
    sb_append_str(&sb, ",\"title_id\":");
    sb_append_json_str(&sb, TARGET_TITLE_ID);
    sb_append_str(&sb, ",\"ps5_ip\":");
    sb_append_json_str(&sb, g_ps5_ip);
    sb_appendf(&sb, ",\"port\":%d,\"target_path\":", HTTP_PORT);
    sb_append_json_str(&sb, TARGET_SAVE_PATH);

    sb_appendf(&sb, ",\"target\":{\"exists\":%s,\"size\":%" PRIu64 ",\"mtime\":%" PRId64
                    ",\"mode\":%u,\"mode_octal\":",
               auto_sw->exists ? "true" : "false",
               auto_sw->size, auto_sw->mtime_sec, (unsigned int)auto_sw->mode);
    sb_append_json_str(&sb, mode_octal);
    sb_appendf(&sb, ",\"mode_ok\":%s,\"active_manual_slots\":%d}",
               mode_ok ? "true" : "false", active_manual_slots);

    sb_append_str(&sb, ",\"watcher\":{\"state\":");
    sb_append_json_str(&sb, wstate);
    sb_appendf(&sb, ",\"settle_remaining_sec\":%" PRId64 ",\"cooldown_remaining_sec\":%" PRId64,
               settle_rem, cd_rem);
    sb_appendf(&sb, ",\"last_hash\":\"%016" PRIx64 "\",\"last_event\":",
               auto_sw->has_last_hash ? auto_sw->last_hash : 0ULL);
    sb_append_json_str(&sb, g_watcher.last_event[0] ? g_watcher.last_event : "Watcher active");
    sb_append_str(&sb, "}");

    sb_appendf(&sb, ",\"ram_watcher\":{\"active\":%s,\"pid\":%d,\"slot_count\":%zu,\"label\":",
               ram_copy.active ? "true" : "false", (int)ram_copy.locked_pid, ram_copy.slot_count);
    sb_append_json_str(&sb, ram_label);
    sb_append_str(&sb, ",\"slots\":[");
    for (size_t i = 0; i < ram_copy.slot_count; i++) {
        const ram_watch_slot_t *rs = &ram_copy.slots[i];
        if (i > 0) sb_append_mem(&sb, ",", 1);
        sb_appendf(&sb,
                   "{\"index\":%zu,\"addr_hex\":\"0x%016" PRIx64 "\",\"region_size\":%" PRIu64
                   ",\"save_ts\":%" PRId64 ",\"hash_hex\":\"%016" PRIx64 "\",\"pending\":%s,\"game_title\":",
                   i, rs->addr, rs->region_size, rs->last_save_ts,
                   rs->has_last_hash ? rs->last_hash : 0ULL,
                   rs->pending_verify ? "true" : "false");
        sb_append_json_str(&sb, rs->last_game_title);
        sb_append_mem(&sb, "}", 1);
    }
    sb_append_str(&sb, "]}");

    sb_appendf(&sb,
               ",\"storage\":{\"total_bytes\":%" PRIu64 ",\"snapshots_bytes\":%" PRIu64
               ",\"ram_bytes\":%" PRIu64 ",\"auto_bytes\":%" PRIu64 ",\"manual_bytes\":%" PRIu64
               ",\"pinned_bytes\":%" PRIu64 ",\"unpinned_bytes\":%" PRIu64
               ",\"keepers_bytes\":%" PRIu64 ",\"pre_restore_bytes\":%" PRIu64
               ",\"warn_bytes\":%" PRIu64 ",\"prune_target_bytes\":%" PRIu64 ",\"warning\":%s}",
               st.total_bytes, st.snapshots_bytes, st.ram_bytes, st.auto_bytes, st.manual_bytes,
               st.pinned_bytes, st.unpinned_bytes, st.keepers_bytes, st.pre_restore_bytes,
               (uint64_t)STORAGE_WARN_BYTES, (uint64_t)PRUNE_TARGET_BYTES,
               (st.total_bytes >= STORAGE_WARN_BYTES) ? "true" : "false");

    sb_appendf(&sb,
               ",\"settings\":{\"toasts\":%s,\"cooldown\":%d,\"ram_cooldown\":%d"
               ",\"auto_prune_enabled\":%s,\"auto_prune_limit_mb\":%d,\"stale_reminder_min\":%d"
               ",\"auto_capture_paused\":%s,\"auto_install_media_tile\":%s}",
               g_settings.toasts_enabled ? "true" : "false",
               g_settings.cooldown_sec,
               g_settings.ram_cooldown_sec,
               g_settings.auto_prune_enabled ? "true" : "false",
               g_settings.auto_prune_limit_mb,
               g_settings.stale_reminder_min,
               g_settings.auto_capture_paused ? "true" : "false",
               g_settings.auto_install_media_tile ? "true" : "false");

    sb_appendf(&sb, ",\"undo\":{\"available\":%s,\"timestamp\":%" PRId64 ",\"size\":%" PRIu64
                    ",\"hash\":\"%016" PRIx64 "\",\"target_slot\":",
               g_undo.available ? "true" : "false",
               g_undo.timestamp, g_undo.size, g_undo.hash);
    sb_append_json_str(&sb, g_undo.target_slot[0] ? g_undo.target_slot : AUTO_SLOT_NAME);
    sb_append_str(&sb, ",\"from_id\":");
    sb_append_json_str(&sb, g_undo.from_id);
    sb_append_str(&sb, ",\"from_label\":");
    sb_append_json_str(&sb, g_undo.from_label);
    sb_append_str(&sb, "}");

    sb_appendf(&sb, ",\"ram_undo\":{\"available\":%s,\"timestamp\":%" PRId64 ",\"from_id\":",
               g_ram_undo.available ? "true" : "false", g_ram_undo.timestamp);
    sb_append_json_str(&sb, g_ram_undo.from_id);
    sb_append_str(&sb, ",\"from_title\":");
    sb_append_json_str(&sb, g_ram_undo.from_title);
    sb_append_str(&sb, "}");

    sb_append_str(&sb, ",\"snapshots\":[");
    for (size_t i = 0; i < g_snap_count; i++) {
        const snapshot_t *s = &g_snaps[i];
        if (i > 0) sb_append_mem(&sb, ",", 1);
        sb_append_str(&sb, "{\"id\":");
        sb_append_json_str(&sb, s->id);
        sb_appendf(&sb, ",\"timestamp\":%" PRId64 ",\"save_ts\":%" PRId64 ",\"size\":%" PRIu64
                        ",\"hash\":\"%016" PRIx64 "\",\"pinned\":%s,\"kind\":",
                   s->timestamp, snap_effective_ts(s), s->size, s->hash,
                   s->pinned ? "true" : "false");
        sb_append_json_str(&sb, s->kind);
        sb_append_str(&sb, ",\"slot\":");
        sb_append_json_str(&sb, s->slot);
        sb_append_str(&sb, ",\"game_title\":");
        sb_append_json_str(&sb, s->game_title);
        sb_append_str(&sb, ",\"label\":");
        sb_append_json_str(&sb, s->label);
        sb_append_mem(&sb, "}", 1);
    }
    sb_append_str(&sb, "]}");

    pthread_mutex_unlock(&g_mutex);

    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

static void handle_api_test_toast(int client_fd) {
    int err = 0;
    int ret = send_ps5_toast_raw("GTA6 Rewind: Test toast", &err);
    char body[160];
    int len = snprintf(body, sizeof(body), "{\"ok\":true,\"ret\":%d,\"errno\":%d}", ret, err);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       body, (len > 0) ? (size_t)len : 0);
}

/*
 * Read-Only Self-Test Endpoint: GET /api/ram-dmap-test
 * Verifies page-table walk + 64-byte DMAP vs mdbg_copyout match on both
 * locked 0x204000 PPSA38500 ASAV slots without writing a single byte.
 */
static void handle_api_ram_dmap_test(int client_fd) {
    pid_t game_pid = 0;
    const char *method = "none";
    if (!is_game_running(&game_pid, &method)) {
        static const char not_run[] =
            "{\"ok\":false,\"cr3\":\"0x0\",\"dmap_base\":\"0x0\","
            "\"slot0_pa\":\"0x0\",\"slot1_pa\":\"0x0\",\"match\":false,"
            "\"detail\":\"PPSA38500 is not running\"}";
        http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                           not_run, sizeof(not_run) - 1);
        return;
    }

    pthread_mutex_lock(&g_ram_io_mutex);

    pid_t locked_pid = 0;
    uint64_t addrs[2] = {0, 0};
    uint8_t mdbg0[64], mdbg1[64];
    int rediscovered = 0;
    char verr_msg[200] = {0};

    if (validate_and_ensure_ram_slots_io_locked(&locked_pid, addrs, mdbg0, mdbg1,
                                                &rediscovered, verr_msg, sizeof(verr_msg)) != 0) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        strbuf_t sb;
        sb_init(&sb);
        sb_appendf(&sb,
                   "{\"ok\":false,\"pid\":%d,\"rediscovered\":%s,\"cr3\":\"0x0\",\"dmap_base\":\"0x0\","
                   "\"slot0_pa\":\"0x0\",\"slot1_pa\":\"0x0\",\"match\":false,\"detail\":",
                   (int)locked_pid, rediscovered ? "true" : "false");
        sb_append_json_str(&sb, verr_msg[0] ? verr_msg : "Requires PPSA38500 with 2 locked 0x204000 ASAV slots");
        sb_append_mem(&sb, "}", 1);
        http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                           sb.data ? sb.data : "{}", sb.len);
        sb_free(&sb);
        return;
    }

    const uint8_t *refs[2] = { mdbg0, mdbg1 };
    dmap_proof_t proof;
    int ok = (ptwalk_verify_slots(locked_pid, addrs, refs, NULL, &proof) == 0);

    pthread_mutex_unlock(&g_ram_io_mutex);

    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":%s,\"pid\":%d,\"rediscovered\":%s,\"step\":",
               ok ? "true" : "false", (int)locked_pid, rediscovered ? "true" : "false");
    sb_append_json_str(&sb, proof.step);
    sb_append_mem(&sb, ",", 1);
    sb_append_dmap_proof_json(&sb, &proof);
    sb_append_mem(&sb, "}", 1);

    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

/*
 * Guarded In-RAM Restore: POST /api/ram-inject
 * - Zero ptrace, zero process freeze (uses verified page-table walk + kernel DMAP copyin)
 * - Mandatory 64-byte pre-write DMAP vs mdbg_copyout proof check on both slots
 * - Atomic pre-inject backups (ram_undo_0.dat / ram_undo_1.dat) + post-write XXH64 verification
 */
static void handle_api_ram_inject(int client_fd, const char *query, const char *body) {
    char id[MAX_ID_LEN + 8] = {0};
    if (!req_get_param(query, body, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }

    char snap_path[512];
    char disp_title[MAX_TITLE_LEN + 1] = {0};

    pthread_mutex_lock(&g_mutex);
    int idx = find_snapshot_idx_locked(id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Snapshot not found");
        return;
    }
    if (strcmp(g_snaps[idx].kind, "ram") != 0) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Only LIVE RAM snapshots can be injected via /api/ram-inject");
        return;
    }
    snap_file_path_for("ram", g_snaps[idx].id, snap_path, sizeof(snap_path));
    snprintf(disp_title, sizeof(disp_title), "%s",
             g_snaps[idx].label[0] ? g_snaps[idx].label :
             (g_snaps[idx].game_title[0] ? g_snaps[idx].game_title : g_snaps[idx].id));
    pthread_mutex_unlock(&g_mutex);

    pid_t game_pid = 0;
    const char *method = "none";
    if (!is_game_running(&game_pid, &method)) {
        http_send_json_msg(client_fd, 409, "Conflict", 0,
                           "PPSA38500 must be running to inject a LIVE RAM snapshot.");
        return;
    }

    uint8_t *inject_buf = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    uint8_t *undo0_buf  = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    uint8_t *undo1_buf  = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    uint8_t *verify_buf = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    if (!inject_buf || !undo0_buf || !undo1_buf || !verify_buf) {
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory allocating 0x204000 buffers");
        return;
    }

    int rrc = read_exact_file(snap_path, inject_buf, RAM_EXACT_SLOT_SIZE);
    if (rrc != 0 || memcmp(inject_buf, "ASAV", 4) != 0) {
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 400, "Bad Request", 0,
                           "Invalid RAM snapshot: must be exactly 0x204000 bytes starting with ASAV");
        return;
    }

    uint64_t expected_hash = xxh64_oneshot(inject_buf, RAM_EXACT_SLOT_SIZE);
    int64_t inj_ts = 0;
    char inj_title[MAX_TITLE_LEN + 1];
    parse_asav_header(inject_buf, RAM_EXACT_SLOT_SIZE, &inj_ts, inj_title, sizeof(inj_title));

    /* Acquire RAM I/O lock to block ram_watcher_thread_fn during entire injection */
    pthread_mutex_lock(&g_ram_io_mutex);

    pid_t locked_pid = 0;
    uint64_t target_addrs[2] = {0, 0};
    int rediscovered = 0;
    char pre_err_msg[200] = {0};

    if (validate_and_ensure_ram_slots_io_locked(&locked_pid, target_addrs, NULL, NULL,
                                                &rediscovered, pre_err_msg, sizeof(pre_err_msg)) != 0) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 409, "Conflict", 0,
                           pre_err_msg[0] ? pre_err_msg :
                           "Requires PPSA38500 running with exactly 2 locked 0x204000 ASAV slots.");
        return;
    }
    uint64_t addr0 = target_addrs[0];
    uint64_t addr1 = target_addrs[1];

    /* Step 1: Read both current live slots & verify ASAV */
    int err0 = 0, err1 = 0;
    int rc0 = mdbg_copyout_chunked(locked_pid, addr0, undo0_buf, RAM_EXACT_SLOT_SIZE, &err0);
    int rc1 = (rc0 == 0) ? mdbg_copyout_chunked(locked_pid, addr1, undo1_buf, RAM_EXACT_SLOT_SIZE, &err1) : -1;

    if (rc0 != 0 || rc1 != 0 || memcmp(undo0_buf, "ASAV", 4) != 0 || memcmp(undo1_buf, "ASAV", 4) != 0) {
        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.need_rediscover = 1;
        pthread_mutex_unlock(&g_ram_mutex);
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        char emsg[200];
        snprintf(emsg, sizeof(emsg),
                 "Aborted before write: live ASAV verification/read failed (s0=%d/%d, s1=%d/%d)",
                 rc0, err0, rc1, err1);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
        return;
    }

    /* Step 2: Atomically back up both live slots before modifying RAM */
    uint64_t undo_h0 = xxh64_oneshot(undo0_buf, RAM_EXACT_SLOT_SIZE);
    uint64_t undo_h1 = xxh64_oneshot(undo1_buf, RAM_EXACT_SLOT_SIZE);
    int bk0 = write_bytes_atomic(RAM_UNDO_0_FILE, undo0_buf, RAM_EXACT_SLOT_SIZE);
    int bk1 = (bk0 == 0) ? write_bytes_atomic(RAM_UNDO_1_FILE, undo1_buf, RAM_EXACT_SLOT_SIZE) : bk0;
    if (bk0 != 0 || bk1 != 0) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        char emsg[160];
        snprintf(emsg, sizeof(emsg), "Aborted: failed to write mandatory RAM undo backups (err %d/%d)", -bk0, -bk1);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
        return;
    }

    pthread_mutex_lock(&g_mutex);
    g_ram_undo.available = 1;
    g_ram_undo.timestamp = (int64_t)time(NULL);
    g_ram_undo.hash0 = undo_h0;
    g_ram_undo.hash1 = undo_h1;
    snprintf(g_ram_undo.from_id, sizeof(g_ram_undo.from_id), "%s", id);
    snprintf(g_ram_undo.from_title, sizeof(g_ram_undo.from_title), "%s", disp_title);
    save_ram_undo_meta_locked();
    pthread_mutex_unlock(&g_mutex);

    /* Step 3: Mandatory 64-byte DMAP proof check + page-by-page kernel_copyin write */
    const uint8_t *inject_ptrs[2]  = { inject_buf, inject_buf };
    const uint8_t *undo_ptrs[2]    = { undo0_buf, undo1_buf };

    dmap_proof_t proof;
    const char *wstep = "ok";
    int werr = 0;
    int wrc = ptwalk_dmap_write_ram(locked_pid, target_addrs, inject_ptrs, undo_ptrs,
                                    RAM_EXACT_SLOT_SIZE, &proof, &wstep, &werr);
    if (wrc != 0) {
        int rolled_back = 0;
        if (wrc != -2) {
            const char *rb_step = NULL;
            int rb_err = 0;
            if (ptwalk_dmap_write_ram(locked_pid, target_addrs, undo_ptrs, NULL,
                                      RAM_EXACT_SLOT_SIZE, NULL, &rb_step, &rb_err) == 0) {
                rolled_back = 1;
            }
        }
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);

        strbuf_t sb;
        sb_init(&sb);
        sb_appendf(&sb, "{\"ok\":false,\"step\":");
        sb_append_json_str(&sb, wstep);
        sb_appendf(&sb, ",\"ret\":%d,\"errno\":%d,\"rolled_back\":%s,",
                   wrc, werr, rolled_back ? "true" : "false");
        sb_append_dmap_proof_json(&sb, &proof);
        sb_append_str(&sb, ",\"error\":");
        char emsg[256];
        snprintf(emsg, sizeof(emsg),
                 wrc == -2
                 ? "Pre-write DMAP 64-byte proof check failed at %s (zero bytes written)"
                 : "DMAP RAM write failed at %s (ret=%d, errno=%d)%s",
                 wstep, wrc, werr, rolled_back ? "; rolled back both slots" : "");
        sb_append_json_str(&sb, emsg);
        sb_append_mem(&sb, "}", 1);
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           sb.data ? sb.data : "{}", sb.len);
        sb_free(&sb);
        return;
    }

    /* Step 4: Post-write read-back via mdbg_copyout and confirm 100% XXH64 hash match */
    int verr0 = 0, verr1 = 0;
    int vrc0 = mdbg_copyout_chunked(locked_pid, addr0, verify_buf, RAM_EXACT_SLOT_SIZE, &verr0);
    uint64_t vh0 = (vrc0 == 0) ? xxh64_oneshot(verify_buf, RAM_EXACT_SLOT_SIZE) : 0;
    int vrc1 = (vrc0 == 0) ? mdbg_copyout_chunked(locked_pid, addr1, verify_buf, RAM_EXACT_SLOT_SIZE, &verr1) : -1;
    uint64_t vh1 = (vrc1 == 0) ? xxh64_oneshot(verify_buf, RAM_EXACT_SLOT_SIZE) : 0;

    if (vrc0 != 0 || vrc1 != 0 || vh0 != expected_hash || vh1 != expected_hash) {
        const char *rb_step = NULL;
        int rb_err = 0;
        int rolled_back = (ptwalk_dmap_write_ram(locked_pid, target_addrs, undo_ptrs, NULL,
                                                 RAM_EXACT_SLOT_SIZE, NULL, &rb_step, &rb_err) == 0);
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);
        const char *vstep = (vrc0 != 0) ? "verify_read_slot0" :
                            (vrc1 != 0) ? "verify_read_slot1" : "verify_hash_mismatch";
        int vret = (vrc0 != 0) ? vrc0 : (vrc1 != 0 ? vrc1 : -1);
        int verr = (vrc0 != 0) ? verr0 : verr1;
        char resp[360];
        int rlen = snprintf(resp, sizeof(resp),
                            "{\"ok\":false,\"step\":\"%s\",\"ret\":%d,\"errno\":%d,\"rolled_back\":%s,"
                            "\"error\":\"Read-back verification failed at %s (ret=%d, errno=%d)%s\"}",
                            vstep, vret, verr, rolled_back ? "true" : "false",
                            vstep, vret, verr, rolled_back ? "; rolled back both slots" : "");
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           resp, (rlen > 0) ? (size_t)rlen : 0);
        return;
    }

    /* Step 5: Sync watcher hashes & debounce immediately so next poll never re-captures or double-toasts */
    pthread_mutex_lock(&g_ram_mutex);
    if (g_ram_watch.locked_pid == locked_pid && g_ram_watch.slot_count >= 2) {
        for (int s = 0; s < 2; s++) {
            g_ram_watch.slots[s].has_last_hash = 1;
            g_ram_watch.slots[s].last_hash = expected_hash;
            g_ram_watch.slots[s].pending_verify = 0;
            g_ram_watch.slots[s].pending_hash = 0;
            g_ram_watch.slots[s].last_save_ts = inj_ts;
            snprintf(g_ram_watch.slots[s].last_game_title,
                     sizeof(g_ram_watch.slots[s].last_game_title), "%s", inj_title);
        }
        g_ram_watch.has_last_debounce_ms = 1;
        g_ram_watch.last_debounce_ms = monotonic_ms();
        g_ram_watch.has_last_capture_mono = 1;
        g_ram_watch.last_capture_mono = monotonic_sec();
    }
    pthread_mutex_unlock(&g_ram_mutex);
    pthread_mutex_unlock(&g_ram_io_mutex);

    free(inject_buf); free(undo0_buf); free(undo1_buf); free(verify_buf);

    pthread_mutex_lock(&g_mutex);
    set_last_event_locked("Live rewind ready: %s (2 slots verified%s)",
                          disp_title, rediscovered ? ", rescanned" : "");
    pthread_mutex_unlock(&g_mutex);

    ps5_notify_always("GTA6 Rewind: Rewind Ready — Pause -> Load Game -> Autosave");

    char resp[400];
    int rlen = snprintf(resp, sizeof(resp),
                        "{\"ok\":true,\"step\":\"ok\",\"ret\":0,\"errno\":0,\"hash_hex\":\"%016" PRIx64 "\","
                        "\"rediscovered\":%s,\"slot0_pa\":\"0x%016" PRIx64 "\",\"slot1_pa\":\"0x%016" PRIx64 "\","
                        "\"message\":\"Rewind Ready — open GTA VI Pause → Load Game → Autosave\"}",
                        expected_hash, rediscovered ? "true" : "false", proof.slot0_pa, proof.slot1_pa);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp, (rlen > 0) ? (size_t)rlen : 0);
}

/*
 * POST /api/ram-undo: Restores ram_undo_0.dat & ram_undo_1.dat back into both live slots
 */
static void handle_api_ram_undo(int client_fd) {
    pid_t game_pid = 0;
    const char *method = "none";
    if (!is_game_running(&game_pid, &method)) {
        http_send_json_msg(client_fd, 409, "Conflict", 0,
                           "PPSA38500 must be running to undo a RAM injection.");
        return;
    }

    uint8_t *undo0_buf  = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    uint8_t *undo1_buf  = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    uint8_t *verify_buf = (uint8_t *)malloc(RAM_EXACT_SLOT_SIZE);
    if (!undo0_buf || !undo1_buf || !verify_buf) {
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
        return;
    }

    int r0 = read_exact_file(RAM_UNDO_0_FILE, undo0_buf, RAM_EXACT_SLOT_SIZE);
    int r1 = (r0 == 0) ? read_exact_file(RAM_UNDO_1_FILE, undo1_buf, RAM_EXACT_SLOT_SIZE) : r0;
    if (r0 != 0 || r1 != 0 || memcmp(undo0_buf, "ASAV", 4) != 0 || memcmp(undo1_buf, "ASAV", 4) != 0) {
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 404, "Not Found", 0,
                           "No valid RAM undo backups (ram_undo_0.dat / ram_undo_1.dat) found.");
        return;
    }

    uint64_t exp_h0 = xxh64_oneshot(undo0_buf, RAM_EXACT_SLOT_SIZE);
    uint64_t exp_h1 = xxh64_oneshot(undo1_buf, RAM_EXACT_SLOT_SIZE);
    int64_t ts0 = 0, ts1 = 0;
    char title0[MAX_TITLE_LEN + 1], title1[MAX_TITLE_LEN + 1];
    parse_asav_header(undo0_buf, RAM_EXACT_SLOT_SIZE, &ts0, title0, sizeof(title0));
    parse_asav_header(undo1_buf, RAM_EXACT_SLOT_SIZE, &ts1, title1, sizeof(title1));

    pthread_mutex_lock(&g_ram_io_mutex);

    pid_t locked_pid = 0;
    uint64_t target_addrs[2] = {0, 0};
    int rediscovered = 0;
    char pre_err_msg[200] = {0};

    if (validate_and_ensure_ram_slots_io_locked(&locked_pid, target_addrs, NULL, NULL,
                                                &rediscovered, pre_err_msg, sizeof(pre_err_msg)) != 0) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        http_send_json_msg(client_fd, 409, "Conflict", 0,
                           pre_err_msg[0] ? pre_err_msg :
                           "Requires PPSA38500 running with 2 locked 0x204000 ASAV slots.");
        return;
    }
    uint64_t addr0 = target_addrs[0];
    uint64_t addr1 = target_addrs[1];

    /* Pre-fault both live slots and capture 64-byte reference headers for DMAP proof check */
    uint8_t live_ref0[64], live_ref1[64];
    int pre_err = 0;
    if (mdbg_copyout_chunked(locked_pid, addr0, verify_buf, RAM_EXACT_SLOT_SIZE, &pre_err) != 0 ||
        memcmp(verify_buf, "ASAV", 4) != 0) {
        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.need_rediscover = 1;
        pthread_mutex_unlock(&g_ram_mutex);
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        char resp[256];
        int rlen = snprintf(resp, sizeof(resp),
                            "{\"ok\":false,\"step\":\"prefault_slot0\",\"ret\":-1,\"errno\":%d,"
                            "\"error\":\"Live RAM slot 0 unreadable or non-ASAV before undo (errno=%d)\"}",
                            pre_err, pre_err);
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           resp, (rlen > 0) ? (size_t)rlen : 0);
        return;
    }
    memcpy(live_ref0, verify_buf, sizeof(live_ref0));

    if (mdbg_copyout_chunked(locked_pid, addr1, verify_buf, RAM_EXACT_SLOT_SIZE, &pre_err) != 0 ||
        memcmp(verify_buf, "ASAV", 4) != 0) {
        pthread_mutex_lock(&g_ram_mutex);
        g_ram_watch.need_rediscover = 1;
        pthread_mutex_unlock(&g_ram_mutex);
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        char resp[256];
        int rlen = snprintf(resp, sizeof(resp),
                            "{\"ok\":false,\"step\":\"prefault_slot1\",\"ret\":-1,\"errno\":%d,"
                            "\"error\":\"Live RAM slot 1 unreadable or non-ASAV before undo (errno=%d)\"}",
                            pre_err, pre_err);
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           resp, (rlen > 0) ? (size_t)rlen : 0);
        return;
    }
    memcpy(live_ref1, verify_buf, sizeof(live_ref1));

    const uint8_t *undo_ptrs[2]    = { undo0_buf, undo1_buf };
    const uint8_t *ref_ptrs[2]     = { live_ref0, live_ref1 };
    dmap_proof_t proof;
    const char *wstep = "ok";
    int werr = 0;
    int wrc = ptwalk_dmap_write_ram(locked_pid, target_addrs, undo_ptrs, ref_ptrs,
                                    RAM_EXACT_SLOT_SIZE, &proof, &wstep, &werr);
    if (wrc != 0) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        strbuf_t sb;
        sb_init(&sb);
        sb_append_str(&sb, "{\"ok\":false,\"step\":");
        sb_append_json_str(&sb, wstep);
        sb_appendf(&sb, ",\"ret\":%d,\"errno\":%d,", wrc, werr);
        sb_append_dmap_proof_json(&sb, &proof);
        sb_append_str(&sb, ",\"error\":");
        char emsg[200];
        snprintf(emsg, sizeof(emsg), "RAM undo DMAP write failed at %s (ret=%d, errno=%d)", wstep, wrc, werr);
        sb_append_json_str(&sb, emsg);
        sb_append_mem(&sb, "}", 1);
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           sb.data ? sb.data : "{}", sb.len);
        sb_free(&sb);
        return;
    }

    int verr0 = 0, verr1 = 0;
    int vrc0 = mdbg_copyout_chunked(locked_pid, addr0, verify_buf, RAM_EXACT_SLOT_SIZE, &verr0);
    uint64_t vh0 = (vrc0 == 0) ? xxh64_oneshot(verify_buf, RAM_EXACT_SLOT_SIZE) : 0;
    int vrc1 = (vrc0 == 0) ? mdbg_copyout_chunked(locked_pid, addr1, verify_buf, RAM_EXACT_SLOT_SIZE, &verr1) : -1;
    uint64_t vh1 = (vrc1 == 0) ? xxh64_oneshot(verify_buf, RAM_EXACT_SLOT_SIZE) : 0;

    if (vrc0 != 0 || vrc1 != 0 || vh0 != exp_h0 || vh1 != exp_h1) {
        pthread_mutex_unlock(&g_ram_io_mutex);
        free(undo0_buf); free(undo1_buf); free(verify_buf);
        const char *vstep = (vrc0 != 0) ? "verify_read_slot0" :
                            (vrc1 != 0) ? "verify_read_slot1" : "verify_hash_mismatch";
        int vret = (vrc0 != 0) ? vrc0 : (vrc1 != 0 ? vrc1 : -1);
        int verr = (vrc0 != 0) ? verr0 : verr1;
        char resp[280];
        int rlen = snprintf(resp, sizeof(resp),
                            "{\"ok\":false,\"step\":\"%s\",\"ret\":%d,\"errno\":%d,"
                            "\"error\":\"RAM undo read-back verification failed at %s\"}",
                            vstep, vret, verr, vstep);
        http_send_response(client_fd, 500, "Internal Server Error", "application/json; charset=utf-8",
                           resp, (rlen > 0) ? (size_t)rlen : 0);
        return;
    }

    pthread_mutex_lock(&g_ram_mutex);
    if (g_ram_watch.locked_pid == locked_pid && g_ram_watch.slot_count >= 2) {
        g_ram_watch.slots[0].has_last_hash = 1;
        g_ram_watch.slots[0].last_hash = exp_h0;
        g_ram_watch.slots[0].pending_verify = 0;
        g_ram_watch.slots[0].pending_hash = 0;
        g_ram_watch.slots[0].last_save_ts = ts0;
        snprintf(g_ram_watch.slots[0].last_game_title, sizeof(g_ram_watch.slots[0].last_game_title), "%s", title0);

        g_ram_watch.slots[1].has_last_hash = 1;
        g_ram_watch.slots[1].last_hash = exp_h1;
        g_ram_watch.slots[1].pending_verify = 0;
        g_ram_watch.slots[1].pending_hash = 0;
        g_ram_watch.slots[1].last_save_ts = ts1;
        snprintf(g_ram_watch.slots[1].last_game_title, sizeof(g_ram_watch.slots[1].last_game_title), "%s", title1);

        g_ram_watch.has_last_debounce_ms = 1;
        g_ram_watch.last_debounce_ms = monotonic_ms();
        g_ram_watch.has_last_capture_mono = 1;
        g_ram_watch.last_capture_mono = monotonic_sec();
    }
    pthread_mutex_unlock(&g_ram_mutex);
    pthread_mutex_unlock(&g_ram_io_mutex);

    free(undo0_buf); free(undo1_buf); free(verify_buf);

    pthread_mutex_lock(&g_mutex);
    set_last_event_locked("Undid live rewind (both slots verified%s)", rediscovered ? ", rescanned" : "");
    pthread_mutex_unlock(&g_mutex);

    ps5_notify_always("GTA6 Rewind: Undo Rewind Ready — Pause -> Load Game -> Autosave");

    char resp[360];
    int rlen = snprintf(resp, sizeof(resp),
                        "{\"ok\":true,\"step\":\"ok\",\"ret\":0,\"errno\":0,\"rediscovered\":%s,"
                        "\"hash0_hex\":\"%016" PRIx64 "\",\"hash1_hex\":\"%016" PRIx64 "\","
                        "\"message\":\"Undo Rewind Ready — open GTA VI Pause → Load Game → Autosave\"}",
                        rediscovered ? "true" : "false", exp_h0, exp_h1);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp, (rlen > 0) ? (size_t)rlen : 0);
}

static void handle_api_snapshot(int client_fd) {
    pid_t game_pid = 0;
    const char *method = "none";
    bool running = is_game_running(&game_pid, &method);

    if (running) {
        if (game_pid <= 0) find_probe_target_pids(&game_pid, NULL);
        if (game_pid <= 0) {
            http_send_json_msg(client_fd, 404, "Not Found", 0,
                               "PPSA38500 is running but PID could not be resolved yet.");
            return;
        }

        uint8_t *buf = (uint8_t *)malloc((size_t)RAM_WATCH_MAX_SIZE);
        uint8_t *best_buf = (uint8_t *)malloc((size_t)RAM_WATCH_MAX_SIZE);
        if (!buf || !best_buf) {
            free(buf); free(best_buf);
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
            return;
        }

        pthread_mutex_lock(&g_ram_io_mutex);

        ram_watch_slot_t slots[RAM_WATCH_MAX_SLOTS];
        size_t slot_count = 0;
        pthread_mutex_lock(&g_ram_mutex);
        if (g_ram_watch.locked_pid != game_pid || g_ram_watch.slot_count == 0 || g_ram_watch.need_rediscover) {
            discover_ram_watch_slots_locked(game_pid);
        }
        slot_count = g_ram_watch.slot_count;
        if (slot_count > 0) memcpy(slots, g_ram_watch.slots, slot_count * sizeof(ram_watch_slot_t));
        pthread_mutex_unlock(&g_ram_mutex);

        if (slot_count == 0) {
            pthread_mutex_unlock(&g_ram_io_mutex);
            free(buf); free(best_buf);
            http_send_json_msg(client_fd, 404, "Not Found", 0,
                               "No active ASAV save buffer found in PPSA38500 RAM yet.");
            return;
        }

        int best_idx = -1;
        int best_is_new = 0;
        int64_t best_ts = -1;
        size_t best_len = 0;
        uint64_t best_hash = 0;
        char best_title[MAX_TITLE_LEN + 1] = {0};

        for (size_t i = 0; i < slot_count; i++) {
            size_t rsize = (size_t)slots[i].region_size;
            if (rsize < RAM_WATCH_MIN_SIZE || rsize > RAM_WATCH_MAX_SIZE) continue;
            int derr = 0;
            if (mdbg_copyout_chunked(game_pid, slots[i].addr, buf, rsize, &derr) != 0) continue;
            if (memcmp(buf, "ASAV", 4) != 0) continue;

            int64_t ts = 0;
            char title[MAX_TITLE_LEN + 1];
            parse_asav_header(buf, rsize, &ts, title, sizeof(title));
            uint64_t h = xxh64_oneshot(buf, rsize);

            pthread_mutex_lock(&g_mutex);
            int is_new = (find_newest_ram_snap_by_hash_locked(h) < 0) ? 1 : 0;
            pthread_mutex_unlock(&g_mutex);

            if (best_idx < 0 || (is_new && !best_is_new) || (is_new == best_is_new && ts > best_ts)) {
                best_idx = (int)i;
                best_is_new = is_new;
                best_ts = ts;
                best_len = rsize;
                best_hash = h;
                snprintf(best_title, sizeof(best_title), "%s", title);
                memcpy(best_buf, buf, rsize);
            }
        }
        free(buf);

        if (best_idx < 0) {
            pthread_mutex_lock(&g_ram_mutex);
            g_ram_watch.need_rediscover = 1;
            pthread_mutex_unlock(&g_ram_mutex);
            pthread_mutex_unlock(&g_ram_io_mutex);
            free(best_buf);
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0,
                               "Failed to read live RAM save slot; watcher will re-discover.");
            return;
        }

        /* Manual Save Checkpoint (RAM) ALWAYS bypasses cooldown/pause and always notifies */
        char msg[256];
        int dup = 0;
        snapshot_t snap;
        int rc = commit_ram_snapshot(best_idx, 1, best_buf, best_len, best_hash, best_ts, best_title,
                                     msg, sizeof(msg), &dup, &snap);
        free(best_buf);

        if (rc == 0) {
            pthread_mutex_lock(&g_ram_mutex);
            if (g_ram_watch.locked_pid == game_pid && (size_t)best_idx < g_ram_watch.slot_count) {
                g_ram_watch.slots[best_idx].has_last_hash = 1;
                g_ram_watch.slots[best_idx].last_hash = best_hash;
                g_ram_watch.slots[best_idx].pending_verify = 0;
                g_ram_watch.slots[best_idx].last_save_ts = best_ts;
                snprintf(g_ram_watch.slots[best_idx].last_game_title,
                         sizeof(g_ram_watch.slots[best_idx].last_game_title), "%s", best_title);
            }
            pthread_mutex_unlock(&g_ram_mutex);
        }
        pthread_mutex_unlock(&g_ram_io_mutex);

        if (rc != 0) {
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
            return;
        }

        strbuf_t sb;
        sb_init(&sb);
        char fname[MAX_ID_LEN + 8];
        snprintf(fname, sizeof(fname), "%s.dat", snap.id);
        if (dup) {
            sb_append_str(&sb, "{\"ok\":true,\"duplicate\":true,\"kind\":\"ram\",\"existing_id\":");
            sb_append_json_str(&sb, snap.id);
            sb_append_str(&sb, ",\"existing_file\":");
            sb_append_json_str(&sb, fname);
            sb_append_str(&sb, ",\"existing_label\":");
            sb_append_json_str(&sb, snap.label);
            sb_append_str(&sb, ",\"existing_title\":");
            sb_append_json_str(&sb, snap.game_title);
            sb_appendf(&sb, ",\"existing_pinned\":%s,\"message\":", snap.pinned ? "true" : "false");
            sb_append_json_str(&sb, msg);
            sb_append_str(&sb, "}");
        } else {
            sb_append_str(&sb, "{\"ok\":true,\"duplicate\":false,\"kind\":\"ram\",\"id\":");
            sb_append_json_str(&sb, snap.id);
            sb_append_str(&sb, ",\"file\":");
            sb_append_json_str(&sb, fname);
            sb_append_str(&sb, ",\"message\":");
            sb_append_json_str(&sb, msg);
            sb_append_str(&sb, "}");
        }
        http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                           sb.data ? sb.data : "{}", sb.len);
        sb_free(&sb);
        return;
    }

    char msg[256];
    char new_id[MAX_ID_LEN + 1] = {0};
    int dedup = 0;
    int existing_idx = -1;

    char existing_id[MAX_ID_LEN + 1] = {0};
    char existing_file[MAX_ID_LEN + 8] = {0};
    char existing_label[MAX_LABEL_LEN + 1] = {0};
    int existing_pinned = 0;

    pthread_mutex_lock(&g_mutex);
    int rc = capture_slot_snapshot_locked(0, 1, "Manual", NULL,
                                          msg, sizeof(msg), &dedup, &existing_idx,
                                          new_id, sizeof(new_id));
    if (rc == 0 && dedup && existing_idx >= 0 && (size_t)existing_idx < g_snap_count) {
        snprintf(existing_id, sizeof(existing_id), "%s", g_snaps[existing_idx].id);
        snprintf(existing_file, sizeof(existing_file), "%s.bin", g_snaps[existing_idx].id);
        snprintf(existing_label, sizeof(existing_label), "%s", g_snaps[existing_idx].label);
        existing_pinned = g_snaps[existing_idx].pinned;
    }
    pthread_mutex_unlock(&g_mutex);

    if (rc == 0) {
        strbuf_t sb;
        sb_init(&sb);
        if (dedup) {
            sb_append_str(&sb, "{\"ok\":true,\"duplicate\":true,\"kind\":\"auto\",\"existing_id\":");
            sb_append_json_str(&sb, existing_id);
            sb_append_str(&sb, ",\"existing_file\":");
            sb_append_json_str(&sb, existing_file);
            sb_append_str(&sb, ",\"existing_label\":");
            sb_append_json_str(&sb, existing_label);
            sb_appendf(&sb, ",\"existing_pinned\":%s,\"message\":", existing_pinned ? "true" : "false");
            sb_append_json_str(&sb, msg);
            sb_append_str(&sb, "}");
        } else {
            char new_file[MAX_ID_LEN + 8];
            snprintf(new_file, sizeof(new_file), "%s.bin", new_id);
            sb_append_str(&sb, "{\"ok\":true,\"duplicate\":false,\"kind\":\"auto\",\"id\":");
            sb_append_json_str(&sb, new_id);
            sb_append_str(&sb, ",\"file\":");
            sb_append_json_str(&sb, new_file);
            sb_append_str(&sb, ",\"message\":");
            sb_append_json_str(&sb, msg);
            sb_append_str(&sb, "}");
        }
        http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                           sb.data ? sb.data : "{}", sb.len);
        sb_free(&sb);
    } else if (rc == -ENOENT) {
        http_send_json_msg(client_fd, 404, "Not Found", 0, msg);
    } else if (rc == -EAGAIN) {
        http_send_json_msg(client_fd, 409, "Conflict", 0, msg);
    } else {
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
    }
}

static void handle_api_restore(int client_fd, const char *query, const char *body) {
    char id[MAX_ID_LEN + 8] = {0};
    char force_str[16] = {0};
    if (!req_get_param(query, body, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }
    int force = 0;
    if (req_get_param(query, body, "force", force_str, sizeof(force_str))) {
        force = (strcmp(force_str, "1") == 0 || strcasecmp(force_str, "true") == 0);
    }

    char msg[256];
    pthread_mutex_lock(&g_mutex);
    int rc = restore_snapshot_locked(id, force, msg, sizeof(msg));
    pthread_mutex_unlock(&g_mutex);

    if (rc == 0) http_send_json_msg(client_fd, 200, "OK", 1, msg);
    else if (rc == -EBUSY) http_send_json_msg(client_fd, 409, "Conflict", 0, msg);
    else if (rc == -ENOENT) http_send_json_msg(client_fd, 404, "Not Found", 0, msg);
    else if (rc == -EINVAL) http_send_json_msg(client_fd, 400, "Bad Request", 0, msg);
    else http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
}

static void handle_api_undo(int client_fd, const char *query, const char *body) {
    char force_str[16] = {0};
    int force = 0;
    if (req_get_param(query, body, "force", force_str, sizeof(force_str))) {
        force = (strcmp(force_str, "1") == 0 || strcasecmp(force_str, "true") == 0);
    }

    char msg[256];
    pthread_mutex_lock(&g_mutex);
    int rc = undo_last_restore_locked(force, msg, sizeof(msg));
    pthread_mutex_unlock(&g_mutex);

    if (rc == 0) http_send_json_msg(client_fd, 200, "OK", 1, msg);
    else if (rc == -EBUSY) http_send_json_msg(client_fd, 409, "Conflict", 0, msg);
    else if (rc == -ENOENT) http_send_json_msg(client_fd, 404, "Not Found", 0, msg);
    else http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
}

static void handle_api_fixperms(int client_fd) {
    char msg[256];
    pthread_mutex_lock(&g_mutex);
    int rc = fix_autosave_perms_locked(msg, sizeof(msg));
    pthread_mutex_unlock(&g_mutex);

    if (rc == 0) http_send_json_msg(client_fd, 200, "OK", 1, msg);
    else if (rc == -EBUSY) http_send_json_msg(client_fd, 409, "Conflict", 0, msg);
    else if (rc == -ENOENT) http_send_json_msg(client_fd, 404, "Not Found", 0, msg);
    else http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
}

static void handle_api_pin(int client_fd, const char *query, const char *body) {
    char id[MAX_ID_LEN + 8] = {0};
    char pin_str[16] = {0};
    if (!req_get_param(query, body, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }
    if (!req_get_param(query, body, "pinned", pin_str, sizeof(pin_str))) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0,
                           "Explicit pinned=1 or pinned=0 parameter is required");
        return;
    }
    int desired_pin = (strcmp(pin_str, "1") == 0 || strcasecmp(pin_str, "true") == 0) ? 1 : 0;

    pthread_mutex_lock(&g_mutex);
    int idx = find_snapshot_idx_locked(id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Snapshot not found");
        return;
    }
    g_snaps[idx].pinned = desired_pin;
    save_snapshots_locked();
    pthread_mutex_unlock(&g_mutex);

    http_send_json_msg(client_fd, 200, "OK", 1, desired_pin ? "Snapshot pinned" : "Snapshot unpinned");
}

static void handle_api_rename(int client_fd, const char *query, const char *body) {
    char id[MAX_ID_LEN + 8] = {0};
    char raw_label[256] = {0};
    char pin_str[16] = {0};
    if (!req_get_param(query, body, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }
    req_get_param(query, body, "label", raw_label, sizeof(raw_label));
    int has_pin = req_get_param(query, body, "pinned", pin_str, sizeof(pin_str));

    char clean[MAX_LABEL_LEN + 1];
    sanitize_text(raw_label, clean, sizeof(clean));

    pthread_mutex_lock(&g_mutex);
    int idx = find_snapshot_idx_locked(id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Snapshot not found");
        return;
    }
    snprintf(g_snaps[idx].label, sizeof(g_snaps[idx].label), "%s", clean);
    if (has_pin) {
        g_snaps[idx].pinned = (strcmp(pin_str, "1") == 0 || strcasecmp(pin_str, "true") == 0) ? 1 : 0;
    }
    save_snapshots_locked();
    pthread_mutex_unlock(&g_mutex);

    http_send_json_msg(client_fd, 200, "OK", 1, clean[0] ? "Snapshot updated" : "Snapshot name cleared");
}

static void handle_api_delete(int client_fd, const char *query, const char *body) {
    char id[MAX_ID_LEN + 8] = {0};
    if (!req_get_param(query, body, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }

    pthread_mutex_lock(&g_mutex);
    int idx = find_snapshot_idx_locked(id);
    if (idx < 0) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Snapshot not found");
        return;
    }
    if (g_snaps[idx].pinned) {
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 403, "Forbidden", 0,
                           "Cannot delete a pinned bookmark. Unpin it first.");
        return;
    }

    char kind_copy[16];
    char slot_copy[MAX_SLOT_LEN + 1];
    snprintf(kind_copy, sizeof(kind_copy), "%s", g_snaps[idx].kind);
    snprintf(slot_copy, sizeof(slot_copy), "%s", g_snaps[idx].slot);

    char fpath[512];
    snap_file_path_for(g_snaps[idx].kind, g_snaps[idx].id, fpath, sizeof(fpath));
    unlink(fpath);

    if ((size_t)idx + 1 < g_snap_count) {
        memmove(&g_snaps[idx], &g_snaps[idx + 1],
                (g_snap_count - (size_t)idx - 1) * sizeof(snapshot_t));
    }
    g_snap_count--;
    save_snapshots_locked();

    if (strcmp(kind_copy, "ram") != 0) {
        int sidx = slot_index_from_name(slot_copy);
        if (sidx >= 0 && find_latest_snap_for_slot_locked(slot_copy) < 0) {
            g_watcher.slots[sidx].has_last_hash = 0;
            g_watcher.slots[sidx].last_hash = 0;
        }
    }

    storage_stats_t st = calc_storage_locked();
    if (st.total_bytes < STORAGE_WARN_BYTES) {
        g_watcher.over_limit_notified = 0;
        g_watcher.last_notified_bytes = 0;
    }
    set_last_event_locked("Deleted snapshot %s", id);
    pthread_mutex_unlock(&g_mutex);

    http_send_json_msg(client_fd, 200, "OK", 1, "Snapshot deleted");
}

static void handle_api_prune(int client_fd) {
    char msg[256];
    size_t deleted = 0;
    uint64_t freed = 0;

    pthread_mutex_lock(&g_mutex);
    prune_unpinned_locked(msg, sizeof(msg), &deleted, &freed);
    pthread_mutex_unlock(&g_mutex);

    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":true,\"deleted\":%zu,\"freed_bytes\":%" PRIu64 ",\"message\":",
               deleted, freed);
    sb_append_json_str(&sb, msg);
    sb_append_str(&sb, "}");
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

static void handle_api_get_settings(int client_fd) {
    char resp[512];
    pthread_mutex_lock(&g_mutex);
    int n = snprintf(resp, sizeof(resp),
                     "{\"ok\":true,\"toasts\":%s,\"cooldown\":%d,\"ram_cooldown\":%d"
                     ",\"auto_prune_enabled\":%s,\"auto_prune_limit_mb\":%d"
                     ",\"stale_reminder_min\":%d,\"auto_capture_paused\":%s"
                     ",\"auto_install_media_tile\":%s}",
                     g_settings.toasts_enabled ? "true" : "false",
                     g_settings.cooldown_sec,
                     g_settings.ram_cooldown_sec,
                     g_settings.auto_prune_enabled ? "true" : "false",
                     g_settings.auto_prune_limit_mb,
                     g_settings.stale_reminder_min,
                     g_settings.auto_capture_paused ? "true" : "false",
                     g_settings.auto_install_media_tile ? "true" : "false");
    pthread_mutex_unlock(&g_mutex);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp, (n > 0) ? (size_t)n : 0);
}

static void handle_api_settings(int client_fd, const char *query, const char *body) {
    char val[32] = {0};
    int changed = 0;

    pthread_mutex_lock(&g_mutex);
    if (req_get_param(query, body, "toasts", val, sizeof(val))) {
        g_settings.toasts_enabled = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0) ? 1 : 0;
        changed = 1;
    }
    if (req_get_param(query, body, "cooldown", val, sizeof(val))) {
        int cd = atoi(val);
        if (cd != 0 && cd != 120 && cd != 300 && cd != 600) {
            pthread_mutex_unlock(&g_mutex);
            http_send_json_msg(client_fd, 400, "Bad Request", 0,
                               "Autosave cooldown must be 0, 120, 300, or 600 seconds");
            return;
        }
        g_settings.cooldown_sec = cd;
        changed = 1;
    }
    if (req_get_param(query, body, "ram_cooldown", val, sizeof(val))) {
        int rcd = atoi(val);
        if (rcd != 0 && rcd != 60 && rcd != 120 && rcd != 300) {
            pthread_mutex_unlock(&g_mutex);
            http_send_json_msg(client_fd, 400, "Bad Request", 0,
                               "Auto-save interval must be 0, 60, 120, or 300 seconds");
            return;
        }
        g_settings.ram_cooldown_sec = rcd;
        changed = 1;
    }
    if (req_get_param(query, body, "auto_prune_enabled", val, sizeof(val))) {
        g_settings.auto_prune_enabled = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0) ? 1 : 0;
        changed = 1;
    }
    if (req_get_param(query, body, "auto_prune_limit_mb", val, sizeof(val))) {
        int mb = atoi(val);
        if (mb != 500 && mb != 750 && mb != 1000 && mb != 1500) {
            pthread_mutex_unlock(&g_mutex);
            http_send_json_msg(client_fd, 400, "Bad Request", 0,
                               "Auto-prune limit must be 500, 750, 1000, or 1500 MB");
            return;
        }
        g_settings.auto_prune_limit_mb = mb;
        changed = 1;
    }
    if (req_get_param(query, body, "stale_reminder_min", val, sizeof(val))) {
        int sm = atoi(val);
        if (sm != 0 && sm != 5 && sm != 10 && sm != 15) {
            pthread_mutex_unlock(&g_mutex);
            http_send_json_msg(client_fd, 400, "Bad Request", 0,
                               "Stale save reminder must be 0, 5, 10, or 15 minutes");
            return;
        }
        g_settings.stale_reminder_min = sm;
        g_watcher.stale_reminder_fired = 0;
        changed = 1;
    }
    int pause_state_changed = 0;
    int new_paused_state = 0;
    if (req_get_param(query, body, "auto_capture_paused", val, sizeof(val))) {
        int prev_paused = g_settings.auto_capture_paused;
        new_paused_state = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0) ? 1 : 0;
        g_settings.auto_capture_paused = new_paused_state;
        if (prev_paused != new_paused_state) {
            pause_state_changed = 1;
            set_last_event_locked(new_paused_state ? "Auto-saves paused" : "Auto-saves resumed");
        }
        changed = 1;
    }
    if (req_get_param(query, body, "auto_install_media_tile", val, sizeof(val))) {
        g_settings.auto_install_media_tile = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0) ? 1 : 0;
        changed = 1;
    }
    if (changed) {
        save_settings_locked();
        if (g_settings.auto_prune_enabled) {
            auto_prune_ram_if_enabled_locked();
        }
    }
    pthread_mutex_unlock(&g_mutex);

    if (pause_state_changed) {
        ps5_notify_always(new_paused_state
                          ? "GTA VI Rewind: Auto-saves paused"
                          : "GTA VI Rewind: Auto-saves resumed");
    }

    http_send_json_msg(client_fd, 200, "OK", 1, "Settings saved");
}

static void handle_api_pause_toggle(int client_fd, const char *query, const char *body) {
    char val[16] = {0};
    int paused = 0;
    int state_changed = 0;

    pthread_mutex_lock(&g_mutex);
    int prev_paused = g_settings.auto_capture_paused;
    if (req_get_param(query, body, "paused", val, sizeof(val))) {
        g_settings.auto_capture_paused = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0) ? 1 : 0;
    } else {
        g_settings.auto_capture_paused = g_settings.auto_capture_paused ? 0 : 1;
    }
    paused = g_settings.auto_capture_paused;
    state_changed = (prev_paused != paused);
    save_settings_locked();
    set_last_event_locked(paused ? "Auto-saves paused (manual & rewind remain active)" : "Auto-saves resumed");
    pthread_mutex_unlock(&g_mutex);

    if (state_changed) {
        ps5_notify_always(paused
                          ? "GTA VI Rewind: Auto-saves paused"
                          : "GTA VI Rewind: Auto-saves resumed");
    }

    char resp[192];
    int len = snprintf(resp, sizeof(resp),
                       "{\"ok\":true,\"auto_capture_paused\":%s,\"message\":\"%s\"}",
                       paused ? "true" : "false",
                       paused ? "Auto-saves paused (manual saves & live rewind stay active)" : "Auto-saves resumed");
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp, (len > 0) ? (size_t)len : 0);
}

/*
 * One-Click USB Export: POST /api/usb-export-pinned
 * Scans /mnt/usb0../mnt/usb7 for the first writable mounted USB drive,
 * creates /mnt/usbX/gta6_rewind/pinned_<YYYYMMDD_HHMMSS>/, copies every pinned
 * snapshot with buffered I/O, and writes manifest.json.
 */
static bool find_writable_usb_root(char *out_root, size_t out_sz) {
    struct stat mnt_st;
    int has_mnt_dev = (stat("/mnt", &mnt_st) == 0);

    for (int i = 0; i <= 7; i++) {
        char cand[32];
        snprintf(cand, sizeof(cand), "/mnt/usb%d", i);

        struct stat st;
        if (stat(cand, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
        if (has_mnt_dev && st.st_dev == mnt_st.st_dev) continue;

        char base[96];
        snprintf(base, sizeof(base), "%s/gta6_rewind", cand);
        if (ensure_dir(base) != 0) continue;

        char probe[128];
        snprintf(probe, sizeof(probe), "%s/.gta6_rw_probe", base);
        int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) continue;
        close(fd);
        unlink(probe);

        snprintf(out_root, out_sz, "%s", cand);
        return true;
    }
    return false;
}

static void handle_api_usb_export_pinned(int client_fd) {
    struct timeval tv = { .tv_sec = 180, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char usb_root[32] = {0};
    if (!find_writable_usb_root(usb_root, sizeof(usb_root))) {
        http_send_json_msg(client_fd, 404, "Not Found", 0, "No mounted USB drive found");
        return;
    }

    /* Snapshot list of pinned entries under lock so slow USB I/O never blocks API */
    snapshot_t *pinned = NULL;
    size_t pinned_count = 0;

    pthread_mutex_lock(&g_mutex);
    for (size_t i = 0; i < g_snap_count; i++) {
        if (g_snaps[i].pinned) pinned_count++;
    }
    if (pinned_count > 0) {
        pinned = (snapshot_t *)malloc(pinned_count * sizeof(snapshot_t));
        if (pinned) {
            size_t o = 0;
            for (size_t i = 0; i < g_snap_count; i++) {
                if (g_snaps[i].pinned) pinned[o++] = g_snaps[i];
            }
        }
    }
    pthread_mutex_unlock(&g_mutex);

    if (pinned_count == 0) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "No pinned snapshots to export");
        return;
    }
    if (!pinned) {
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
        return;
    }

    time_t now = time(NULL);
    struct tm tm_buf;
    localtime_r(&now, &tm_buf);

    char export_dir[256];
    snprintf(export_dir, sizeof(export_dir),
             "%s/gta6_rewind/pinned_%04d%02d%02d_%02d%02d%02d",
             usb_root,
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);

    if (ensure_dir(export_dir) != 0) {
        free(pinned);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0,
                           "Failed creating export directory on USB drive");
        return;
    }

    strbuf_t mf;
    sb_init(&mf);
    sb_appendf(&mf, "{\n  \"version\": \"" APP_VERSION "\",\n  \"exported_at\": %" PRId64 ",\n  \"snapshots\": [\n",
               (int64_t)now);

    size_t exported = 0;
    uint64_t total_bytes = 0;
    int copy_err = 0;

    for (size_t i = 0; i < pinned_count; i++) {
        const snapshot_t *s = &pinned[i];
        char src_path[512];
        char dst_name[128];
        char dst_path[512];
        snap_file_path_for(s->kind, s->id, src_path, sizeof(src_path));
        snprintf(dst_name, sizeof(dst_name), "%s.%s", s->id, (strcmp(s->kind, "ram") == 0) ? "dat" : "bin");
        snprintf(dst_path, sizeof(dst_path), "%s/%s", export_dir, dst_name);

        uint64_t copied = 0;
        int rc = copy_file_buffered(src_path, dst_path, &copied);
        if (rc != 0) {
            copy_err = rc;
            break;
        }

        if (exported > 0) sb_append_str(&mf, ",\n");
        sb_append_str(&mf, "    {\"id\":");
        sb_append_json_str(&mf, s->id);
        sb_append_str(&mf, ",\"filename\":");
        sb_append_json_str(&mf, dst_name);
        sb_append_str(&mf, ",\"kind\":");
        sb_append_json_str(&mf, s->kind);
        sb_append_str(&mf, ",\"slot\":");
        sb_append_json_str(&mf, s->slot);
        sb_appendf(&mf, ",\"save_ts\":%" PRId64 ",\"timestamp\":%" PRId64 ",\"size\":%" PRIu64 ",\"hash\":\"%016" PRIx64 "\"",
                   snap_effective_ts(s), s->timestamp, copied, s->hash);
        sb_append_str(&mf, ",\"game_title\":");
        sb_append_json_str(&mf, s->game_title);
        sb_append_str(&mf, ",\"label\":");
        sb_append_json_str(&mf, s->label);
        sb_append_mem(&mf, "}", 1);

        exported++;
        total_bytes += copied;
    }

    free(pinned);

    if (copy_err != 0) {
        sb_free(&mf);
        char emsg[160];
        snprintf(emsg, sizeof(emsg), "USB export failed while copying file (errno %d)", -copy_err);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
        return;
    }

    sb_appendf(&mf, "\n  ],\n  \"count\": %zu,\n  \"total_bytes\": %" PRIu64 "\n}\n",
               exported, total_bytes);

    char mf_path[320];
    snprintf(mf_path, sizeof(mf_path), "%s/manifest.json", export_dir);
    int mfd = open(mf_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    int mrc = 0;
    if (mfd < 0) {
        mrc = -errno;
    } else {
        if (mf.data && mf.len > 0) mrc = write_all_fd(mfd, mf.data, mf.len);
        if (mrc == 0 && fsync(mfd) != 0) mrc = -errno;
        close(mfd);
    }
    sb_free(&mf);

    if (mrc != 0) {
        char emsg[160];
        snprintf(emsg, sizeof(emsg), "USB export failed writing manifest.json (errno %d)", -mrc);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
        return;
    }

    char sz_str[32];
    format_bytes(total_bytes, sz_str, sizeof(sz_str));

    pthread_mutex_lock(&g_mutex);
    set_last_event_locked("Exported %zu pinned saves (%s) to %s", exported, sz_str, export_dir);
    pthread_mutex_unlock(&g_mutex);

    ps5_notify_always("GTA6 Rewind: Backed up %zu pinned saves to USB (%s)",
                      exported, sz_str);

    strbuf_t resp;
    sb_init(&resp);
    sb_append_str(&resp, "{\"ok\":true,\"path\":");
    sb_append_json_str(&resp, export_dir);
    sb_appendf(&resp, ",\"count\":%zu,\"bytes\":%" PRIu64 "}", exported, total_bytes);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp.data ? resp.data : "{}", resp.len);
    sb_free(&resp);
}

static void remove_own_pid_file(void);

static void handle_api_shutdown(int client_fd, const char *query, const char *body) {
    char silent_str[16] = {0};
    int silent = 0;
    if (req_get_param(query, body, "silent", silent_str, sizeof(silent_str))) {
        silent = (strcmp(silent_str, "1") == 0 || strcasecmp(silent_str, "true") == 0);
    }
    http_send_json_msg(client_fd, 200, "OK", 1, "GTA VI Rewind background service stopping");
    shutdown(client_fd, SHUT_WR);
    close(client_fd);
    if (!silent) {
        send_ps5_toast_raw("GTA VI Rewind stopped", NULL);
    }
    request_daemon_shutdown();
    remove_own_pid_file();
    usleep(150000);
    _exit(0);
}

static void handle_api_ram_probe(int client_fd) {
    struct timeval tv = { .tv_sec = 120, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t *chunk_buf = (uint8_t *)malloc(RAM_SCAN_CHUNK);
    uint8_t *dump_buf = (uint8_t *)malloc(RAM_DUMP_SIZE);
    if (!chunk_buf || !dump_buf) {
        free(chunk_buf); free(dump_buf);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0,
                           "Out of memory allocating RAM scan buffers");
        return;
    }

    int64_t t0 = monotonic_ms();
    pid_t game_pid = 0;
    pid_t shell_pid = 0;
    find_probe_target_pids(&game_pid, &shell_pid);

    ram_proc_diag_t game_diag;
    ram_proc_diag_t shell_diag;

    pthread_mutex_lock(&g_ram_mutex);
    g_ram_hit_count = 0;
    memset(g_ram_hits, 0, sizeof(g_ram_hits));

    scan_pid_ram_locked(game_pid, TARGET_TITLE_ID, &game_diag, chunk_buf, dump_buf);
    scan_pid_ram_locked(shell_pid, "SceShellCore", &shell_diag, chunk_buf, dump_buf);

    int64_t elapsed_ms = monotonic_ms() - t0;
    uint64_t total_bytes = game_diag.bytes_scanned + shell_diag.bytes_scanned;

    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb,
               "{\"ok\":true,\"game_pid\":%d,\"shellcore_pid\":%d"
               ",\"mb_scanned\":%.2f,\"elapsed_ms\":%" PRId64
               ",\"hit_count\":%zu,\"procs\":[",
               (int)game_pid, (int)shell_pid,
               (double)total_bytes / (1024.0 * 1024.0), elapsed_ms,
               g_ram_hit_count);
    sb_append_proc_diag_json(&sb, &game_diag);
    sb_append_mem(&sb, ",", 1);
    sb_append_proc_diag_json(&sb, &shell_diag);
    sb_append_str(&sb, "],\"hits\":");
    sb_append_ram_hits_json(&sb);
    sb_append_str(&sb, "}");

    pthread_mutex_unlock(&g_ram_mutex);
    free(chunk_buf); free(dump_buf);

    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

static void handle_api_ram_recheck(int client_fd) {
    struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    uint8_t *dump_buf = (uint8_t *)malloc(RAM_DUMP_SIZE);
    if (!dump_buf) {
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
        return;
    }

    int64_t t0 = monotonic_ms();
    size_t changed_count = 0;

    pthread_mutex_lock(&g_ram_mutex);
    if (g_ram_hit_count == 0) {
        pthread_mutex_unlock(&g_ram_mutex);
        free(dump_buf);
        http_send_json_msg(client_fd, 400, "Bad Request", 0,
                           "No cached RAM candidates. Run Scan RAM first.");
        return;
    }

    for (size_t i = 0; i < g_ram_hit_count; i++) {
        ram_hit_t *h = &g_ram_hits[i];
        size_t len = (h->read_len > 0 && h->read_len <= RAM_DUMP_SIZE) ? h->read_len : RAM_DUMP_SIZE;
        int derr = 0;
        int drc = mdbg_copyout_chunked(h->pid, h->addr, dump_buf, len, &derr);
        h->last_ret = drc;
        h->last_errno = derr;
        if (drc == 0) {
            uint64_t new_hash = xxh64_oneshot(dump_buf, len);
            h->prev_hash = h->hash;
            h->changed = (new_hash != h->hash) ? 1 : 0;
            h->hash = new_hash;
            if (h->changed) changed_count++;
            size_t plen = (len < 64) ? len : 64;
            memcpy(h->preview, dump_buf, plen);
        } else {
            h->changed = 0;
        }
    }

    int64_t elapsed_ms = monotonic_ms() - t0;

    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb,
               "{\"ok\":true,\"elapsed_ms\":%" PRId64 ",\"hit_count\":%zu,\"changed_count\":%zu,\"hits\":",
               elapsed_ms, g_ram_hit_count, changed_count);
    sb_append_ram_hits_json(&sb);
    sb_append_str(&sb, "}");

    pthread_mutex_unlock(&g_ram_mutex);
    free(dump_buf);

    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

static void handle_api_ram_dump(int client_fd, const char *query) {
    char idx_str[16] = {0};
    if (!form_get_param(query, "idx", idx_str, sizeof(idx_str)) || !isdigit((unsigned char)idx_str[0])) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Missing or invalid idx parameter");
        return;
    }
    int idx = atoi(idx_str);

    pid_t pid = 0;
    uint64_t addr = 0;
    size_t dlen = RAM_DUMP_SIZE;

    pthread_mutex_lock(&g_ram_mutex);
    if (idx < 0 || (size_t)idx >= g_ram_hit_count) {
        pthread_mutex_unlock(&g_ram_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "RAM probe candidate index not found");
        return;
    }
    pid = g_ram_hits[idx].pid;
    addr = g_ram_hits[idx].addr;
    dlen = (g_ram_hits[idx].read_len > 0 && g_ram_hits[idx].read_len <= RAM_DUMP_SIZE)
           ? g_ram_hits[idx].read_len : RAM_DUMP_SIZE;
    pthread_mutex_unlock(&g_ram_mutex);

    uint8_t *dump_buf = (uint8_t *)malloc(dlen);
    if (!dump_buf) {
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
        return;
    }

    int derr = 0;
    int drc = mdbg_copyout_chunked(pid, addr, dump_buf, dlen, &derr);
    if (drc != 0) {
        free(dump_buf);
        char msg[128];
        snprintf(msg, sizeof(msg), "mdbg_copyout failed (ret=%d, errno=%d)", drc, derr);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, msg);
        return;
    }

    struct timeval tv = { .tv_sec = 60, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/octet-stream\r\n"
                        "Content-Disposition: attachment; filename=\"memory_ram_probe.dat\"\r\n"
                        "Content-Length: %zu\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n"
                        "\r\n",
                        dlen);
    if (hlen > 0 && send_all_sock(client_fd, hdr, (size_t)hlen) == 0) {
        size_t sent = 0;
        while (sent < dlen) {
            size_t step = dlen - sent;
            if (step > COPY_BUF_SIZE) step = COPY_BUF_SIZE;
            if (send_all_sock(client_fd, dump_buf + sent, step) != 0) break;
            sent += step;
        }
    }
    free(dump_buf);
}

static void zip_sanitize_slug(const char *raw, char *dst, size_t dst_sz);

static void format_readable_snap_filename(const snapshot_t *s, char *out_name, size_t out_sz) {
    time_t ts = (time_t)snap_effective_ts(s);
    struct tm tm_buf;
    localtime_r(&ts, &tm_buf);

    char ts_str[24];
    snprintf(ts_str, sizeof(ts_str), "%04d-%02d-%02d_%02d-%02d-%02d",
             tm_buf.tm_year + 1900, tm_buf.tm_mon + 1, tm_buf.tm_mday,
             tm_buf.tm_hour, tm_buf.tm_min, tm_buf.tm_sec);

    char slot_part[16] = {0};
    if (strcmp(s->kind, "manual") == 0) {
        int sidx = slot_index_from_name(s->slot);
        if (sidx >= 1) snprintf(slot_part, sizeof(slot_part), "_slot%02d", sidx - 1);
        else snprintf(slot_part, sizeof(slot_part), "_manual");
    }

    char slug[48] = {0};
    if (s->label[0]) zip_sanitize_slug(s->label, slug, sizeof(slug));
    else if (s->game_title[0]) zip_sanitize_slug(s->game_title, slug, sizeof(slug));
    if (!slug[0]) {
        if (strcmp(s->kind, "ram") == 0) snprintf(slug, sizeof(slug), "Live_RAM");
        else if (strcmp(s->kind, "manual") == 0) snprintf(slug, sizeof(slug), "Manual_Save");
        else snprintf(slug, sizeof(slug), "Disk_Backup");
    }

    uint32_t h8 = (uint32_t)(s->hash >> 32);
    snprintf(out_name, out_sz, "%s%s_%s_%08x.dat", ts_str, slot_part, slug, h8);
}

static void handle_api_download(int client_fd, const char *query) {
    char id[MAX_ID_LEN + 8] = {0};
    if (!form_get_param(query, "id", id, sizeof(id)) || !is_valid_snap_id(id)) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid or missing snapshot id");
        return;
    }

    char fpath[512];
    char dl_name[192];
    int fd = -1;
    uint64_t fsize = 0;

    pthread_mutex_lock(&g_mutex);
    int idx = find_snapshot_idx_locked(id);
    if (idx >= 0) {
        const snapshot_t *s = &g_snaps[idx];
        snap_file_path_for(s->kind, s->id, fpath, sizeof(fpath));
        format_readable_snap_filename(s, dl_name, sizeof(dl_name));
        fd = open(fpath, O_RDONLY);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0) fsize = (uint64_t)st.st_size;
            else { close(fd); fd = -1; }
        }
    }
    pthread_mutex_unlock(&g_mutex);

    if (fd < 0) {
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Snapshot file not found");
        return;
    }

    stream_fd_response(client_fd, fd, fsize, "application/octet-stream", dl_name);
    close(fd);
}

/* -------------------------------------------------------------------------
 * Zero-Dependency Streaming ZIP32 Export (GET /api/export-zip?scope=all|keepers)
 * - Pure C, STORE (method 0), IEEE CRC-32, UTF-8 flag 0x0800
 * - Zero temp files on /data, 64 KB buffered I/O, exact upfront Content-Length
 * - Dedicated detached pthread + g_export_in_progress auto-prune pause guard
 * ------------------------------------------------------------------------- */

typedef struct {
    char           arc_name[256];
    char           disk_path[512];
    const uint8_t *mem_data;
    uint32_t       size;
    uint32_t       crc32;
    uint32_t       lfh_offset;
    uint16_t       dos_time;
    uint16_t       dos_date;
    uint16_t       name_len;
} zip_entry_t;

typedef struct {
    int client_fd;
    int scope_keepers; /* 0 = all, 1 = keepers (pinned + manual + manifest.json) */
} zip_export_job_t;

static inline void zip_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
}

static inline void zip_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void zip_encode_dos_time(int64_t unix_ts, uint16_t *out_time, uint16_t *out_date) {
    time_t t = (time_t)(unix_ts > 0 ? unix_ts : time(NULL));
    struct tm tm_buf;
    localtime_r(&t, &tm_buf);
    int yr = tm_buf.tm_year + 1900;
    if (yr < 1980) yr = 1980;
    if (yr > 2107) yr = 2107;
    *out_time = (uint16_t)(((tm_buf.tm_hour & 0x1F) << 11) |
                           ((tm_buf.tm_min & 0x3F) << 5) |
                           ((tm_buf.tm_sec / 2) & 0x1F));
    *out_date = (uint16_t)((((yr - 1980) & 0x7F) << 9) |
                           (((tm_buf.tm_mon + 1) & 0x0F) << 5) |
                           (tm_buf.tm_mday & 0x1F));
}

static void zip_sanitize_slug(const char *raw, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    dst[0] = '\0';
    if (!raw || !raw[0]) return;

    const char *p = raw;
    while (*p == ' ' || *p == '\t') p++;
    if (strncasecmp(p, "(Autosave)", 10) == 0) {
        p += 10;
        while (*p == ' ' || *p == '\t') p++;
    } else if (strncasecmp(p, "Disk Backup", 11) == 0) {
        p += 11;
        while (*p && (*p == ' ' || (unsigned char)*p == 0xC2 || (unsigned char)*p == 0xB7 || *p == '-' || *p == ':')) p++;
    } else if (strncasecmp(p, "Save Backup", 11) == 0) {
        p += 11;
        while (*p && (*p == ' ' || (unsigned char)*p == 0xC2 || (unsigned char)*p == 0xB7 || *p == '-' || *p == ':')) p++;
    }

    size_t o = 0;
    int prev_us = 1;
    size_t max_o = (dst_sz - 1 < 40) ? (dst_sz - 1) : 40;
    while (*p && o < max_o) {
        unsigned char c = (unsigned char)*p++;
        if (isalnum(c) || c == '-') {
            dst[o++] = (char)c;
            prev_us = 0;
        } else if (!prev_us) {
            dst[o++] = '_';
            prev_us = 1;
        }
    }
    while (o > 0 && (dst[o - 1] == '_' || dst[o - 1] == '-')) o--;
    dst[o] = '\0';
}

static bool zip_arc_name_exists(const zip_entry_t *entries, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i].arc_name, name) == 0) return true;
    }
    return false;
}

static void zip_build_unique_snap_name(const snapshot_t *s,
                                       const zip_entry_t *entries,
                                       size_t count,
                                       char *out_name,
                                       size_t out_sz) {
    const char *folder;
    if (s->pinned) folder = "pinned";
    else if (strcmp(s->kind, "manual") == 0) folder = "manual";
    else if (strcmp(s->kind, "ram") == 0) folder = "autosaves/live_ram";
    else folder = "autosaves/disk";

    char fname[192];
    format_readable_snap_filename(s, fname, sizeof(fname));
    size_t flen = strlen(fname);
    char stem[192];
    if (flen > 4 && strcmp(fname + flen - 4, ".dat") == 0) {
        memcpy(stem, fname, flen - 4);
        stem[flen - 4] = '\0';
    } else {
        snprintf(stem, sizeof(stem), "%s", fname);
    }

    snprintf(out_name, out_sz, "%s/%s.dat", folder, stem);
    int dup_n = 2;
    while (zip_arc_name_exists(entries, count, out_name)) {
        snprintf(out_name, out_sz, "%s/%s_%d.dat", folder, stem, dup_n++);
    }
}

static int zip_emit_lfh(int fd, const zip_entry_t *e) {
    uint8_t hdr[30];
    zip_put32(hdr + 0,  0x04034B50U);
    zip_put16(hdr + 4,  20U);          /* version needed: 2.0 */
    zip_put16(hdr + 6,  0x0800U);      /* UTF-8 filename flag */
    zip_put16(hdr + 8,  0U);           /* compression: STORE */
    zip_put16(hdr + 10, e->dos_time);
    zip_put16(hdr + 12, e->dos_date);
    zip_put32(hdr + 14, e->crc32);
    zip_put32(hdr + 18, e->size);
    zip_put32(hdr + 22, e->size);
    zip_put16(hdr + 26, e->name_len);
    zip_put16(hdr + 28, 0U);
    if (send_all_sock(fd, hdr, sizeof(hdr)) != 0) return -1;
    if (send_all_sock(fd, e->arc_name, e->name_len) != 0) return -1;
    return 0;
}

static int zip_emit_cdfh(int fd, const zip_entry_t *e) {
    uint8_t hdr[46];
    zip_put32(hdr + 0,  0x02014B50U);
    zip_put16(hdr + 4,  0x0314U);      /* version made by: UNIX 2.0 */
    zip_put16(hdr + 6,  20U);          /* version needed: 2.0 */
    zip_put16(hdr + 8,  0x0800U);      /* UTF-8 filename flag */
    zip_put16(hdr + 10, 0U);           /* compression: STORE */
    zip_put16(hdr + 12, e->dos_time);
    zip_put16(hdr + 14, e->dos_date);
    zip_put32(hdr + 16, e->crc32);
    zip_put32(hdr + 20, e->size);
    zip_put32(hdr + 24, e->size);
    zip_put16(hdr + 28, e->name_len);
    zip_put16(hdr + 30, 0U);           /* extra len */
    zip_put16(hdr + 32, 0U);           /* comment len */
    zip_put16(hdr + 34, 0U);           /* disk start */
    zip_put16(hdr + 36, 0U);           /* internal attrs */
    zip_put32(hdr + 38, 0100644U << 16); /* external attrs: regular file 0644 */
    zip_put32(hdr + 42, e->lfh_offset);
    if (send_all_sock(fd, hdr, sizeof(hdr)) != 0) return -1;
    if (send_all_sock(fd, e->arc_name, e->name_len) != 0) return -1;
    return 0;
}

static int zip_emit_eocd(int fd, uint16_t count, uint32_t cd_size, uint32_t cd_offset) {
    uint8_t eocd[22];
    zip_put32(eocd + 0,  0x06054B50U);
    zip_put16(eocd + 4,  0U);
    zip_put16(eocd + 6,  0U);
    zip_put16(eocd + 8,  count);
    zip_put16(eocd + 10, count);
    zip_put32(eocd + 12, cd_size);
    zip_put32(eocd + 16, cd_offset);
    zip_put16(eocd + 20, 0U);
    return send_all_sock(fd, eocd, sizeof(eocd));
}

static void *zip_export_thread_fn(void *arg) {
    zip_export_job_t *job = (zip_export_job_t *)arg;
    int client_fd = job->client_fd;
    int scope_keepers = job->scope_keepers;
    const char *scope_str = scope_keepers ? "keepers" : "all";
    free(job);

    int nodelay = 1;
    int sndbuf = SOCK_SNDBUF_SIZE;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    struct timeval tv = { .tv_sec = 120, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    /* Pause background auto-pruning while this export runs */
    pthread_mutex_lock(&g_mutex);
    g_export_in_progress++;

    size_t max_entries = g_snap_count + 4;
    snapshot_t *snaps_copy = NULL;
    size_t snap_sel_count = 0;
    if (g_snap_count > 0) {
        snaps_copy = (snapshot_t *)malloc(g_snap_count * sizeof(snapshot_t));
        if (snaps_copy) {
            for (size_t i = 0; i < g_snap_count; i++) {
                const snapshot_t *s = &g_snaps[i];
                if (scope_keepers && !s->pinned && strcmp(s->kind, "manual") != 0) continue;
                snaps_copy[snap_sel_count++] = *s;
            }
        }
    }
    pthread_mutex_unlock(&g_mutex);

    if (snap_sel_count == 0) {
        free(snaps_copy);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0,
                           scope_keepers
                           ? "No pinned or manual snapshots available to export."
                           : "No snapshots available to export.");
        close(client_fd);
        return NULL;
    }

    zip_entry_t *entries = (zip_entry_t *)calloc(max_entries, sizeof(zip_entry_t));
    if (!entries) {
        free(snaps_copy);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory preparing ZIP export");
        close(client_fd);
        return NULL;
    }

    time_t now = time(NULL);
    strbuf_t mf;
    sb_init(&mf);
    sb_appendf(&mf,
               "{\n  \"version\": \"" APP_VERSION "\",\n  \"scope\": \"%s\",\n  \"exported_at\": %" PRId64 ",\n  \"snapshots\": [\n",
               scope_str, (int64_t)now);

    size_t entry_count = 0;
    size_t snap_added = 0;
    uint64_t total_snap_bytes = 0;
    int oversized = 0;

    for (size_t i = 0; i < snap_sel_count; i++) {
        const snapshot_t *s = &snaps_copy[i];
        char disk_path[512];
        snap_file_path_for(s->kind, s->id, disk_path, sizeof(disk_path));

        struct stat st;
        if (stat(disk_path, &st) != 0 || !S_ISREG(st.st_mode)) continue;
        if ((uint64_t)st.st_size > ZIP32_MAX_ARCHIVE_BYTES) {
            oversized = 1;
            break;
        }

        zip_entry_t *e = &entries[entry_count];
        zip_build_unique_snap_name(s, entries, entry_count, e->arc_name, sizeof(e->arc_name));
        snprintf(e->disk_path, sizeof(e->disk_path), "%s", disk_path);
        e->mem_data = NULL;
        e->size = (uint32_t)st.st_size;
        e->name_len = (uint16_t)strlen(e->arc_name);
        zip_encode_dos_time(snap_effective_ts(s), &e->dos_time, &e->dos_date);
        entry_count++;

        if (snap_added > 0) sb_append_str(&mf, ",\n");
        const char *ext_kind = (strcmp(s->kind, "ram") == 0) ? "live_ram" :
                               (strcmp(s->kind, "manual") == 0) ? "manual" : "disk";
        int slot_num = -1;
        if (strcmp(s->kind, "manual") == 0) {
            int sidx = slot_index_from_name(s->slot);
            if (sidx >= 1) slot_num = sidx - 1;
        }
        int64_t eff_ts = snap_effective_ts(s);

        sb_append_str(&mf, "    {\"archive_path\":");
        sb_append_json_str(&mf, e->arc_name);
        sb_append_str(&mf, ",\"id\":");
        sb_append_json_str(&mf, s->id);
        sb_append_str(&mf, ",\"kind\":");
        sb_append_json_str(&mf, ext_kind);
        if (slot_num >= 0) sb_appendf(&mf, ",\"slot\":%d", slot_num);
        else sb_append_str(&mf, ",\"slot\":null");
        sb_append_str(&mf, ",\"slot_name\":");
        sb_append_json_str(&mf, s->slot);
        sb_append_str(&mf, ",\"mission\":");
        sb_append_json_str(&mf, s->game_title);
        sb_append_str(&mf, ",\"tag\":");
        sb_append_json_str(&mf, s->label);
        sb_appendf(&mf, ",\"ts\":%" PRId64 ",\"pinned\":%s,\"size\":%" PRIu32 ",\"hash\":\"%016" PRIx64 "\"}",
                   eff_ts, s->pinned ? "true" : "false", e->size, s->hash);

        snap_added++;
        total_snap_bytes += (uint64_t)e->size;
    }
    free(snaps_copy);

    if (!oversized && snap_added > 0) {
        /* For scope=all, include saved settings.conf and snapshots.db under config/ */
        if (!scope_keepers) {
            static const struct { const char *src; const char *arc; } extras[2] = {
                { SETTINGS_FILE, "config/settings.conf" },
                { METADATA_FILE, "config/snapshots.db" }
            };
            for (int x = 0; x < 2; x++) {
                struct stat est;
                if (stat(extras[x].src, &est) == 0 && S_ISREG(est.st_mode) &&
                    (uint64_t)est.st_size <= ZIP32_MAX_ARCHIVE_BYTES) {
                    zip_entry_t *e = &entries[entry_count++];
                    snprintf(e->arc_name, sizeof(e->arc_name), "%s", extras[x].arc);
                    snprintf(e->disk_path, sizeof(e->disk_path), "%s", extras[x].src);
                    e->mem_data = NULL;
                    e->size = (uint32_t)est.st_size;
                    e->name_len = (uint16_t)strlen(e->arc_name);
                    zip_encode_dos_time((int64_t)est.st_mtim.tv_sec, &e->dos_time, &e->dos_date);
                }
            }
        }

        sb_appendf(&mf, "\n  ],\n  \"count\": %zu,\n  \"total_snapshot_bytes\": %" PRIu64 "\n}\n",
                   snap_added, total_snap_bytes);

        zip_entry_t *me = &entries[entry_count++];
        snprintf(me->arc_name, sizeof(me->arc_name), "manifest.json");
        me->disk_path[0] = '\0';
        me->mem_data = (const uint8_t *)(mf.data ? mf.data : "{}");
        me->size = (uint32_t)(mf.data ? mf.len : 2);
        me->name_len = (uint16_t)strlen(me->arc_name);
        zip_encode_dos_time((int64_t)now, &me->dos_time, &me->dos_date);
    }

    /* Compute exact upfront Content-Length & enforce ZIP32 4 GiB limit */
    uint64_t lfh_total = 0;
    uint64_t cd_total = 0;
    for (size_t i = 0; i < entry_count; i++) {
        lfh_total += 30ULL + (uint64_t)entries[i].name_len + (uint64_t)entries[i].size;
        cd_total  += 46ULL + (uint64_t)entries[i].name_len;
    }
    uint64_t archive_total = lfh_total + cd_total + 22ULL;

    if (oversized || entry_count > 65535 || archive_total > ZIP32_MAX_ARCHIVE_BYTES) {
        sb_free(&mf);
        free(entries);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 413, "Payload Too Large", 0,
                           "Archive exceeds the 4 GiB ZIP32 limit. Prune old autosaves or use Download Pinned & Manual.");
        close(client_fd);
        return NULL;
    }

    if (snap_added == 0) {
        sb_free(&mf);
        free(entries);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 404, "Not Found", 0, "No snapshot files found on disk for export.");
        close(client_fd);
        return NULL;
    }

    uint8_t *io_buf = (uint8_t *)malloc(ZIP_IO_BUF_SIZE);
    if (!io_buf) {
        sb_free(&mf);
        free(entries);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory allocating ZIP stream buffer");
        close(client_fd);
        return NULL;
    }

    struct tm tm_now;
    localtime_r(&now, &tm_now);
    char dl_name[96];
    snprintf(dl_name, sizeof(dl_name), "gta6-rewind-%s-%04d%02d%02d-%02d%02d%02d.zip",
             scope_str,
             tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec);

    char hdr[512];
    int hlen = snprintf(hdr, sizeof(hdr),
                        "HTTP/1.1 200 OK\r\n"
                        "Content-Type: application/zip\r\n"
                        "Content-Disposition: attachment; filename=\"%s\"\r\n"
                        "Content-Length: %" PRIu64 "\r\n"
                        "Cache-Control: no-store\r\n"
                        "Connection: close\r\n"
                        "\r\n",
                        dl_name, archive_total);

    int ok = (hlen > 0 && send_all_sock(client_fd, hdr, (size_t)hlen) == 0);
    uint64_t offset = 0;

    for (size_t i = 0; i < entry_count && ok; i++) {
        zip_entry_t *e = &entries[i];
        e->lfh_offset = (uint32_t)offset;

        if (e->mem_data != NULL) {
            e->crc32 = crc32_update(0U, e->mem_data, e->size);
            if (zip_emit_lfh(client_fd, e) != 0 ||
                (e->size > 0 && send_all_sock(client_fd, e->mem_data, e->size) != 0)) {
                ok = 0;
                break;
            }
        } else {
            int ffd = open(e->disk_path, O_RDONLY);
            if (ffd < 0) {
                ok = 0;
                break;
            }

            /* Pass 1: Quick 64 KB buffered read to compute exact IEEE CRC-32 */
            uint32_t crc = 0U;
            uint64_t rem = e->size;
            while (rem > 0) {
                size_t want = (rem > ZIP_IO_BUF_SIZE) ? ZIP_IO_BUF_SIZE : (size_t)rem;
                ssize_t r = read(ffd, io_buf, want);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    ok = 0;
                    break;
                }
                if (r == 0) {
                    ok = 0;
                    break;
                }
                crc = crc32_update(crc, io_buf, (size_t)r);
                rem -= (uint64_t)r;
            }

            if (!ok || lseek(ffd, 0, SEEK_SET) != 0) {
                close(ffd);
                ok = 0;
                break;
            }

            e->crc32 = crc;
            if (zip_emit_lfh(client_fd, e) != 0) {
                close(ffd);
                ok = 0;
                break;
            }

            /* Pass 2: Stream file payload in 64 KB chunks */
            rem = e->size;
            while (rem > 0) {
                size_t want = (rem > ZIP_IO_BUF_SIZE) ? ZIP_IO_BUF_SIZE : (size_t)rem;
                ssize_t r = read(ffd, io_buf, want);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    ok = 0;
                    break;
                }
                if (r == 0) {
                    ok = 0;
                    break;
                }
                if (send_all_sock(client_fd, io_buf, (size_t)r) != 0) {
                    ok = 0;
                    break;
                }
                rem -= (uint64_t)r;
            }
            close(ffd);
        }

        if (ok) {
            offset += 30ULL + (uint64_t)e->name_len + (uint64_t)e->size;
        }
    }

    if (ok) {
        uint32_t cd_offset = (uint32_t)offset;
        uint64_t cd_written = 0;
        for (size_t i = 0; i < entry_count && ok; i++) {
            if (zip_emit_cdfh(client_fd, &entries[i]) != 0) {
                ok = 0;
                break;
            }
            cd_written += 46ULL + (uint64_t)entries[i].name_len;
        }
        if (ok) {
            (void)zip_emit_eocd(client_fd, (uint16_t)entry_count, (uint32_t)cd_written, cd_offset);
        }
    }

    free(io_buf);
    sb_free(&mf);
    free(entries);

    pthread_mutex_lock(&g_mutex);
    if (g_export_in_progress > 0) g_export_in_progress--;
    if (ok) {
        char sz_str[32];
        format_bytes(archive_total, sz_str, sizeof(sz_str));
        set_last_event_locked("Exported %s ZIP (%zu saves, %s)", scope_str, snap_added, sz_str);
    }
    pthread_mutex_unlock(&g_mutex);

    close(client_fd);
    return NULL;
}

static int dispatch_api_export_zip(int client_fd, const char *query) {
    char scope[24] = {0};
    int scope_keepers = 0;
    if (form_get_param(query, "scope", scope, sizeof(scope)) && scope[0]) {
        if (strcmp(scope, "keepers") == 0) {
            scope_keepers = 1;
        } else if (strcmp(scope, "all") == 0) {
            scope_keepers = 0;
        } else {
            http_send_json_msg(client_fd, 400, "Bad Request", 0,
                               "Invalid scope parameter (use scope=all or scope=keepers)");
            return 0;
        }
    }

    zip_export_job_t *job = (zip_export_job_t *)malloc(sizeof(zip_export_job_t));
    if (!job) {
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory");
        return 0;
    }
    job->client_fd = client_fd;
    job->scope_keepers = scope_keepers;

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int rc = pthread_create(&tid, &attr, zip_export_thread_fn, job);
    pthread_attr_destroy(&attr);

    if (rc != 0) {
        free(job);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0,
                           "Failed to launch ZIP export thread");
        return 0;
    }
    return 1; /* client_fd ownership transferred to zip_export_thread_fn */
}

/* -------------------------------------------------------------------------
 * Streaming Checkpoint Import (POST /api/import-snapshot)
 * - Streams raw binary request body in 64 KB chunks to .tmp (zero full-file RAM buffer)
 * - Computes XXH64 + inspects ASAV header while streaming
 * - Strict ASAV validation for kind=live_ram, conflict=rename|replace|skip, atomic rename()
 * ------------------------------------------------------------------------- */

static bool snap_tag_exists_locked(const char *tag, int ignore_idx) {
    if (!tag || !tag[0]) return false;
    for (size_t i = 0; i < g_snap_count; i++) {
        if ((int)i == ignore_idx) continue;
        if (g_snaps[i].label[0] && strcasecmp(g_snaps[i].label, tag) == 0) return true;
    }
    return false;
}

static int find_snap_by_tag_locked(const char *tag) {
    if (!tag || !tag[0]) return -1;
    for (size_t i = 0; i < g_snap_count; i++) {
        if (g_snaps[i].label[0] && strcasecmp(g_snaps[i].label, tag) == 0) return (int)i;
    }
    return -1;
}

static int find_snap_by_hash_locked(uint64_t hash) {
    for (size_t i = 0; i < g_snap_count; i++) {
        if (g_snaps[i].hash == hash) return (int)i;
    }
    return -1;
}

static void make_unique_import_tag_locked(const char *base_tag, char *out_tag, size_t out_sz) {
    snprintf(out_tag, out_sz, "%s", base_tag);
    if (!out_tag[0] || !snap_tag_exists_locked(out_tag, -1)) return;

    char cand[MAX_LABEL_LEN + 1];
    size_t blen = strlen(base_tag);
    int has_imp_suffix = (blen >= 11 && strcasecmp(base_tag + blen - 11, " (Imported)") == 0);

    if (!has_imp_suffix) {
        size_t max_base = (out_sz > 12) ? (out_sz - 12) : 0;
        snprintf(cand, sizeof(cand), "%.*s (Imported)", (int)max_base, base_tag);
        if (!snap_tag_exists_locked(cand, -1)) {
            snprintf(out_tag, out_sz, "%s", cand);
            return;
        }
    }

    for (int n = 2; n < 1000; n++) {
        char suf[16];
        snprintf(suf, sizeof(suf), " (%d)", n);
        size_t slen = strlen(suf);
        size_t max_base = (out_sz > slen + 1) ? (out_sz - slen - 1) : 0;
        snprintf(cand, sizeof(cand), "%.*s%s", (int)max_base, base_tag, suf);
        if (!snap_tag_exists_locked(cand, -1)) {
            snprintf(out_tag, out_sz, "%s", cand);
            return;
        }
    }
}

static void handle_api_import_snapshot(int client_fd,
                                       const char *query,
                                       uint64_t content_len,
                                       const uint8_t *initial_data,
                                       size_t initial_len) {
    if (content_len == 0) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Empty upload body (Content-Length must be > 0)");
        return;
    }
    if (content_len > MAX_IMPORT_BYTES) {
        http_send_json_msg(client_fd, 413, "Payload Too Large", 0,
                           "Snapshot exceeds 64 MB maximum single-file import limit");
        return;
    }

    char kind_param[24] = "auto";
    char slot_param[48] = {0};
    char raw_mission[256] = {0};
    char raw_tag[256] = {0};
    char ts_param[32] = {0};
    char pinned_param[16] = {0};
    char conflict_param[24] = "rename";
    char replace_id[MAX_ID_LEN + 8] = {0};

    form_get_param(query, "kind", kind_param, sizeof(kind_param));
    int has_slot_param = form_get_param(query, "slot", slot_param, sizeof(slot_param)) ? 1 : 0;
    form_get_param(query, "mission", raw_mission, sizeof(raw_mission));
    form_get_param(query, "tag", raw_tag, sizeof(raw_tag));
    form_get_param(query, "ts", ts_param, sizeof(ts_param));
    form_get_param(query, "pinned", pinned_param, sizeof(pinned_param));
    form_get_param(query, "conflict", conflict_param, sizeof(conflict_param));
    form_get_param(query, "replace_id", replace_id, sizeof(replace_id));

    int req_kind = 0; /* 0 = auto, 1 = live_ram, 2 = disk, 3 = manual */
    if (strcasecmp(kind_param, "auto") == 0 || kind_param[0] == '\0') req_kind = 0;
    else if (strcasecmp(kind_param, "live_ram") == 0 || strcasecmp(kind_param, "ram") == 0) req_kind = 1;
    else if (strcasecmp(kind_param, "disk") == 0) req_kind = 2;
    else if (strcasecmp(kind_param, "manual") == 0) req_kind = 3;
    else {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid kind (use auto, live_ram, disk, or manual)");
        return;
    }

    int slot_num = -1;
    if (has_slot_param && slot_param[0] && strcasecmp(slot_param, "null") != 0) {
        if (isdigit((unsigned char)slot_param[0])) {
            slot_num = atoi(slot_param);
        } else {
            int sidx = slot_index_from_name(slot_param);
            if (sidx >= 1) slot_num = sidx - 1;
        }
        if (slot_num < 0 || slot_num >= MANUAL_SLOT_COUNT) {
            http_send_json_msg(client_fd, 400, "Bad Request", 0, "Manual slot must be between 0 and 14");
            return;
        }
    }
    if (req_kind == 3 && slot_num < 0) slot_num = 0;

    int conflict_mode = 0; /* 0 = rename, 1 = replace, 2 = skip */
    if (strcasecmp(conflict_param, "rename") == 0 || conflict_param[0] == '\0') conflict_mode = 0;
    else if (strcasecmp(conflict_param, "replace") == 0) conflict_mode = 1;
    else if (strcasecmp(conflict_param, "skip") == 0) conflict_mode = 2;
    else {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Invalid conflict mode (use rename, replace, or skip)");
        return;
    }

    int req_pinned = (strcmp(pinned_param, "1") == 0 || strcasecmp(pinned_param, "true") == 0) ? 1 : 0;
    int64_t req_ts = ts_param[0] ? (int64_t)strtoll(ts_param, NULL, 10) : 0;
    if (req_ts < 946684800LL || req_ts > 4102444800LL) req_ts = 0;

    char clean_mission[MAX_TITLE_LEN + 1] = {0};
    char clean_tag[MAX_LABEL_LEN + 1] = {0};
    sanitize_text(raw_mission, clean_mission, sizeof(clean_mission));
    sanitize_text(raw_tag, clean_tag, sizeof(clean_tag));

    struct timeval tv_rcv = { .tv_sec = 120, .tv_usec = 0 };
    struct timeval tv_snd = { .tv_sec = 30, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv_rcv, sizeof(tv_rcv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv_snd, sizeof(tv_snd));

    static unsigned long g_import_seq = 0;
    unsigned long my_seq = 0;
    pthread_mutex_lock(&g_mutex);
    g_export_in_progress++;
    my_seq = ++g_import_seq;
    pthread_mutex_unlock(&g_mutex);

    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s/import_%" PRId64 "_%lu.tmp",
             BASE_DIR, monotonic_ms(), my_seq);

    int tmp_fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (tmp_fd < 0) {
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Failed creating temporary import file");
        return;
    }

    uint8_t *io_buf = (uint8_t *)malloc(ZIP_IO_BUF_SIZE);
    if (!io_buf) {
        close(tmp_fd);
        unlink(tmp_path);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory allocating import stream buffer");
        return;
    }

    xxh64_state_t xxh;
    xxh64_init(&xxh, 0);
    uint8_t hdr_buf[256];
    size_t hdr_got = 0;
    uint64_t written = 0;
    int io_err = 0;

    /* Consume any body bytes already read with the HTTP header packet */
    if (initial_len > 0) {
        size_t take = initial_len;
        if ((uint64_t)take > content_len) take = (size_t)content_len;
        if (hdr_got < sizeof(hdr_buf)) {
            size_t hcopy = sizeof(hdr_buf) - hdr_got;
            if (take < hcopy) hcopy = take;
            memcpy(hdr_buf + hdr_got, initial_data, hcopy);
            hdr_got += hcopy;
        }
        xxh64_update(&xxh, initial_data, take);
        if (write_all_fd(tmp_fd, initial_data, take) != 0) io_err = EIO;
        else written += (uint64_t)take;
    }

    /* Stream remaining bytes from socket in 64 KB chunks */
    while (io_err == 0 && written < content_len) {
        uint64_t rem = content_len - written;
        size_t want = (rem > ZIP_IO_BUF_SIZE) ? ZIP_IO_BUF_SIZE : (size_t)rem;
        ssize_t n = recv(client_fd, io_buf, want, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            io_err = errno ? errno : EIO;
            break;
        }
        if (n == 0) {
            io_err = EPIPE;
            break;
        }
        if (hdr_got < sizeof(hdr_buf)) {
            size_t hcopy = sizeof(hdr_buf) - hdr_got;
            if ((size_t)n < hcopy) hcopy = (size_t)n;
            memcpy(hdr_buf + hdr_got, io_buf, hcopy);
            hdr_got += hcopy;
        }
        xxh64_update(&xxh, io_buf, (size_t)n);
        if (write_all_fd(tmp_fd, io_buf, (size_t)n) != 0) {
            io_err = EIO;
            break;
        }
        written += (uint64_t)n;
    }

    free(io_buf);
    if (io_err == 0 && fsync(tmp_fd) != 0) io_err = errno ? errno : EIO;
    close(tmp_fd);

    if (io_err != 0 || written != content_len) {
        unlink(tmp_path);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        char emsg[160];
        snprintf(emsg, sizeof(emsg),
                 "Incomplete upload stream (received %" PRIu64 "/%" PRIu64 " bytes, err %d)",
                 written, content_len, io_err);
        http_send_json_msg(client_fd, 400, "Bad Request", 0, emsg);
        return;
    }

    uint64_t file_hash = xxh64_digest(&xxh);
    int has_asav = (hdr_got >= 4 && memcmp(hdr_buf, "ASAV", 4) == 0);
    int64_t asav_ts = 0;
    char asav_title[MAX_TITLE_LEN + 1] = {0};
    if (has_asav) {
        parse_asav_header(hdr_buf, hdr_got, &asav_ts, asav_title, sizeof(asav_title));
    }

    /* Strict safety guard: never register a non-ASAV file as Live RAM */
    if (req_kind == 1 && !has_asav) {
        unlink(tmp_path);
        pthread_mutex_lock(&g_mutex);
        if (g_export_in_progress > 0) g_export_in_progress--;
        pthread_mutex_unlock(&g_mutex);
        http_send_json_msg(client_fd, 400, "Bad Request", 0,
                           "Invalid Live RAM file: missing ASAV header. Select Disk Autosave or Manual Save instead.");
        return;
    }

    const char *internal_kind = "auto";
    const char *ext_kind = "disk";
    char slot_name[MAX_SLOT_LEN + 1];

    if (req_kind == 1 || (req_kind == 0 && has_asav)) {
        internal_kind = "ram";
        ext_kind = "live_ram";
        snprintf(slot_name, sizeof(slot_name), "ram_import");
    } else if (req_kind == 3 || (req_kind == 0 && slot_num >= 0)) {
        internal_kind = "manual";
        ext_kind = "manual";
        snprintf(slot_name, sizeof(slot_name), "sdimg_SAVEDATASARC%04d", (slot_num >= 0) ? slot_num : 0);
    } else {
        internal_kind = "auto";
        ext_kind = "disk";
        snprintf(slot_name, sizeof(slot_name), "%s", AUTO_SLOT_NAME);
    }

    time_t now = time(NULL);
    int64_t eff_ts = (req_ts > 0) ? req_ts : (asav_ts > 0 ? asav_ts : (int64_t)now);

    char final_mission[MAX_TITLE_LEN + 1] = {0};
    if (clean_mission[0]) {
        snprintf(final_mission, sizeof(final_mission), "%s", clean_mission);
    } else if (asav_title[0]) {
        snprintf(final_mission, sizeof(final_mission), "%s", asav_title);
    } else if (strcmp(internal_kind, "auto") == 0) {
        format_disk_backup_title(eff_ts, NULL, final_mission, sizeof(final_mission));
    }

    char final_id[MAX_ID_LEN + 1] = {0};
    char final_tag[MAX_LABEL_LEN + 1] = {0};

    pthread_mutex_lock(&g_mutex);

    if (conflict_mode == 2) {
        int dup_h = find_snap_by_hash_locked(file_hash);
        int dup_r = (replace_id[0] && is_valid_snap_id(replace_id)) ? find_snapshot_idx_locked(replace_id) : -1;
        int dup_t = clean_tag[0] ? find_snap_by_tag_locked(clean_tag) : -1;
        if (dup_h >= 0 || dup_r >= 0 || dup_t >= 0) {
            unlink(tmp_path);
            if (g_export_in_progress > 0) g_export_in_progress--;
            pthread_mutex_unlock(&g_mutex);
            static const char skip_json[] = "{\"ok\":true,\"status\":\"skipped\",\"reason\":\"duplicate\"}";
            http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                               skip_json, sizeof(skip_json) - 1);
            return;
        }
    }

    int replace_idx = -1;
    if (conflict_mode == 1) {
        if (replace_id[0] && is_valid_snap_id(replace_id)) {
            replace_idx = find_snapshot_idx_locked(replace_id);
        }
        if (replace_idx < 0 && clean_tag[0]) {
            replace_idx = find_snap_by_tag_locked(clean_tag);
        }
    }

    if (replace_idx >= 0) {
        snapshot_t *old = &g_snaps[replace_idx];
        char old_path[512];
        snap_file_path_for(old->kind, old->id, old_path, sizeof(old_path));

        if (strcmp(old->kind, internal_kind) == 0) {
            snprintf(final_id, sizeof(final_id), "%s", old->id);
        } else if (strcmp(internal_kind, "ram") == 0) {
            generate_ram_snap_id_locked((time_t)eff_ts, file_hash, final_id, sizeof(final_id));
        } else {
            slot_watch_t tmp_sw;
            memset(&tmp_sw, 0, sizeof(tmp_sw));
            tmp_sw.is_manual = (strcmp(internal_kind, "manual") == 0) ? 1 : 0;
            tmp_sw.manual_idx = (slot_num >= 0) ? slot_num : 0;
            generate_disk_snap_id_locked((time_t)eff_ts, &tmp_sw, final_id, sizeof(final_id));
        }

        char final_path[512];
        snap_file_path_for(internal_kind, final_id, final_path, sizeof(final_path));
        if (rename(tmp_path, final_path) != 0) {
            int rerr = errno;
            unlink(tmp_path);
            if (g_export_in_progress > 0) g_export_in_progress--;
            pthread_mutex_unlock(&g_mutex);
            char emsg[128];
            snprintf(emsg, sizeof(emsg), "Failed moving imported file into place (errno %d)", rerr);
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
            return;
        }
        if (strcmp(old_path, final_path) != 0) unlink(old_path);

        snprintf(final_tag, sizeof(final_tag), "%s", clean_tag);
        snprintf(old->id, sizeof(old->id), "%s", final_id);
        old->timestamp = (int64_t)now;
        old->save_ts = eff_ts;
        old->size = written;
        old->hash = file_hash;
        old->pinned = req_pinned;
        snprintf(old->kind, sizeof(old->kind), "%s", internal_kind);
        snprintf(old->slot, sizeof(old->slot), "%s", slot_name);
        snprintf(old->game_title, sizeof(old->game_title), "%s", final_mission);
        snprintf(old->label, sizeof(old->label), "%s", final_tag);
    } else {
        if (strcmp(internal_kind, "ram") == 0) {
            generate_ram_snap_id_locked((time_t)eff_ts, file_hash, final_id, sizeof(final_id));
        } else {
            slot_watch_t tmp_sw;
            memset(&tmp_sw, 0, sizeof(tmp_sw));
            tmp_sw.is_manual = (strcmp(internal_kind, "manual") == 0) ? 1 : 0;
            tmp_sw.manual_idx = (slot_num >= 0) ? slot_num : 0;
            generate_disk_snap_id_locked((time_t)eff_ts, &tmp_sw, final_id, sizeof(final_id));
        }

        make_unique_import_tag_locked(clean_tag, final_tag, sizeof(final_tag));

        char final_path[512];
        snap_file_path_for(internal_kind, final_id, final_path, sizeof(final_path));
        if (rename(tmp_path, final_path) != 0) {
            int rerr = errno;
            unlink(tmp_path);
            if (g_export_in_progress > 0) g_export_in_progress--;
            pthread_mutex_unlock(&g_mutex);
            char emsg[128];
            snprintf(emsg, sizeof(emsg), "Failed moving imported file into place (errno %d)", rerr);
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0, emsg);
            return;
        }

        snapshot_t s;
        memset(&s, 0, sizeof(s));
        snprintf(s.id, sizeof(s.id), "%s", final_id);
        s.timestamp = (int64_t)now;
        s.save_ts = eff_ts;
        s.size = written;
        s.hash = file_hash;
        s.pinned = req_pinned;
        snprintf(s.kind, sizeof(s.kind), "%s", internal_kind);
        snprintf(s.slot, sizeof(s.slot), "%s", slot_name);
        snprintf(s.game_title, sizeof(s.game_title), "%s", final_mission);
        snprintf(s.label, sizeof(s.label), "%s", final_tag);

        if (add_snapshot_mem_locked(&s) != 0) {
            unlink(final_path);
            if (g_export_in_progress > 0) g_export_in_progress--;
            pthread_mutex_unlock(&g_mutex);
            http_send_json_msg(client_fd, 500, "Internal Server Error", 0, "Out of memory storing imported snapshot");
            return;
        }
    }

    sort_snapshots_locked();
    save_snapshots_locked();
    if (g_export_in_progress > 0) g_export_in_progress--;

    char sz_str[32];
    format_bytes(written, sz_str, sizeof(sz_str));
    const char *disp = final_tag[0] ? final_tag : (final_mission[0] ? final_mission : final_id);
    set_last_event_locked("Imported %s (%s, %s)", disp, ext_kind, sz_str);
    pthread_mutex_unlock(&g_mutex);

    strbuf_t resp;
    sb_init(&resp);
    sb_append_str(&resp, "{\"ok\":true,\"status\":\"imported\",\"id\":");
    sb_append_json_str(&resp, final_id);
    sb_append_str(&resp, ",\"kind\":");
    sb_append_json_str(&resp, ext_kind);
    sb_append_str(&resp, ",\"tag\":");
    sb_append_json_str(&resp, final_tag);
    sb_appendf(&resp, ",\"size\":%" PRIu64 ",\"hash\":\"%016" PRIx64 "\"}", written, file_hash);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       resp.data ? resp.data : "{}", resp.len);
    sb_free(&resp);
}

static void handle_pldmgr_payloads_json(int client_fd, const char *host_hdr) {
    char host[128];
    size_t o = 0;
    if (host_hdr && host_hdr[0]) {
        for (const char *p = host_hdr; *p && o + 1 < sizeof(host); p++) {
            unsigned char c = (unsigned char)*p;
            if (isalnum(c) || c == '.' || c == ':' || c == '-' || c == '[' || c == ']') {
                host[o++] = (char)c;
            }
        }
    }
    host[o] = '\0';
    if (host[0] == '\0') {
        snprintf(host, sizeof(host), "%s", PLDMGR_FALLBACK_HOST);
    }

    char body[768];
    int len = snprintf(body, sizeof(body),
                       "{\"name\":\"GTA VI Rewind\",\"icons_url\":\"icons.json\",\"payloads\":[{"
                       "\"id\":\"gta6-rewind\","
                       "\"name\":\"GTA VI Rewind\","
                       "\"filename\":\"gta6-rewind.elf\","
                       "\"url\":\"http://%s/pldmgr/gta6-rewind.elf\","
                       "\"version\":\"" APP_VERSION "\","
                       "\"category\":\"Game Mods\","
                       "\"description\":\"Live mid-session RAM & manual save rewind tool for GTA VI (PPSA38500).\","
                       "\"author\":\"m97khaled\","
                       "\"icon_key\":\"gta6-rewind\""
                       "}]}\n",
                       host);
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       body, (len > 0) ? (size_t)len : 0);
}

static void handle_pldmgr_elf(int client_fd) {
    int fd = -1;
    uint64_t fsize = 0;

    for (size_t i = 0; i < sizeof(PLDMGR_ELF_CANDIDATES) / sizeof(PLDMGR_ELF_CANDIDATES[0]); i++) {
        fd = open(PLDMGR_ELF_CANDIDATES[i], O_RDONLY);
        if (fd >= 0) {
            struct stat st;
            if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode)) {
                fsize = (uint64_t)st.st_size;
                break;
            }
            close(fd);
            fd = -1;
        }
    }

    if (fd < 0) {
        http_send_json_msg(client_fd, 404, "Not Found", 0,
                           "Installed gta6-rewind.elf not found in /data/pldmgr/payloads/ or /data/gta6_rewind/");
        return;
    }

    stream_fd_response(client_fd, fd, fsize, "application/octet-stream", "gta6-rewind.elf");
    close(fd);
}

/* -------------------------------------------------------------------------
 * PS5 Media-Tab Home Shortcut (Native sceKernelLoadStartModule + Auto-Install)
 * ------------------------------------------------------------------------- */

typedef int (*fn_appinst_init_t)(void);
typedef int (*fn_appinst_term_t)(void);
typedef int (*fn_appinst_install_all_t)(void *arg);
typedef int (*fn_appinst_uninstall_t)(const char *title_id);
typedef int (*fn_appinst_install_dir_t)(const char *title_id, const char *dir, void *arg);

static pthread_mutex_t g_media_tile_op_mu = PTHREAD_MUTEX_INITIALIZER;
static int             g_media_tile_op_active = 0;

typedef struct {
    int  has_result;
    int  ok;
    int  code;
    char source[16];     /* "startup", "manual", or "none" */
    char step[48];
    char last_step[48];
    char method[32];
    char error[256];
} media_tile_diag_t;

static media_tile_diag_t g_media_tile_diag;

typedef struct {
    pthread_mutex_t      mu;
    pthread_cond_t       cv;
    int                  refcount;
    int                  is_remove;
    int                  done;
    int                  ok;
    int                  installed;
    int                  code;
    const char *volatile last_step;
    char                 step[48];
    char                 method[32];
    char                 error[256];
} media_tile_job_t;

static void media_tile_job_release(media_tile_job_t *job) {
    int should_free = 0;
    pthread_mutex_lock(&job->mu);
    job->refcount--;
    if (job->refcount <= 0) should_free = 1;
    pthread_mutex_unlock(&job->mu);
    if (should_free) {
        pthread_cond_destroy(&job->cv);
        pthread_mutex_destroy(&job->mu);
        free(job);
    }
}

static void record_media_tile_diag(const char *source, int ok, const char *step,
                                   const char *last_step, const char *method,
                                   int code, const char *error) {
    pthread_mutex_lock(&g_media_tile_op_mu);
    g_media_tile_diag.has_result = 1;
    g_media_tile_diag.ok = ok ? 1 : 0;
    g_media_tile_diag.code = code;
    snprintf(g_media_tile_diag.source, sizeof(g_media_tile_diag.source), "%s", source ? source : "manual");
    snprintf(g_media_tile_diag.step, sizeof(g_media_tile_diag.step), "%s", (step && step[0]) ? step : "unknown");
    snprintf(g_media_tile_diag.last_step, sizeof(g_media_tile_diag.last_step), "%s",
             (last_step && last_step[0]) ? last_step : g_media_tile_diag.step);
    snprintf(g_media_tile_diag.method, sizeof(g_media_tile_diag.method), "%s", (method && method[0]) ? method : "none");
    snprintf(g_media_tile_diag.error, sizeof(g_media_tile_diag.error), "%s", error ? error : "");
    pthread_mutex_unlock(&g_media_tile_op_mu);
}

static int file_matches_bytes(const char *path, const uint8_t *data, size_t len) {
    struct stat st;
    if (stat(path, &st) != 0 || (uint64_t)st.st_size != (uint64_t)len) return 0;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;
    uint8_t *buf = (uint8_t *)malloc(len ? len : 1);
    if (!buf) {
        close(fd);
        return 0;
    }
    size_t got = 0;
    while (got < len) {
        ssize_t n = read(fd, buf + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        got += (size_t)n;
    }
    close(fd);
    int eq = (got == len && memcmp(buf, data, len) == 0);
    free(buf);
    return eq;
}

static int write_file_if_changed(const char *path, const uint8_t *data, size_t len) {
    if (file_matches_bytes(path, data, len)) return 0;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -errno;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            int e = errno;
            close(fd);
            return -e;
        }
        off += (size_t)n;
    }
    fsync(fd);
    close(fd);
    chmod(path, 0644);
    return 0;
}

static int media_tile_files_present(void) {
    struct stat st1, st2;
    return (stat(MEDIA_TILE_PARAM_PATH, &st1) == 0 &&
            stat(MEDIA_TILE_ICON_PATH, &st2) == 0) ? 1 : 0;
}

static int media_tile_files_up_to_date(void) {
    return (file_matches_bytes(MEDIA_TILE_PARAM_PATH,
                               (const uint8_t *)MEDIA_TILE_PARAM_JSON,
                               sizeof(MEDIA_TILE_PARAM_JSON) - 1) &&
            file_matches_bytes(MEDIA_TILE_ICON_PATH,
                               TILE_ICON_PNG,
                               sizeof(TILE_ICON_PNG))) ? 1 : 0;
}

static void *resolve_appinst_sym(int mod_handle, pid_t resolve_pid, uint32_t khandle,
                                 const char *sym_name) {
    void *addr = NULL;
    if (mod_handle > 0 && sceKernelDlsym(mod_handle, sym_name, &addr) == 0 && addr != NULL) {
        return addr;
    }
    if (khandle != 0) {
        char nid[12];
        nid_encode(sym_name, nid);
        intptr_t sym = kernel_dynlib_resolve(resolve_pid, khandle, nid);
        if (sym != 0 && sym != (intptr_t)-1) {
            return (void *)sym;
        }
    }
    return NULL;
}

static void *media_tile_worker_fn(void *arg) {
    media_tile_job_t *job = (media_tile_job_t *)arg;
    int ok = 0;
    int installed = 0;
    int code = 0;
    char step[48] = "mkdir_write";
    char method[32] = "none";
    char error[256] = {0};

    fn_appinst_init_t        fn_init = NULL;
    fn_appinst_term_t        fn_term = NULL;
    fn_appinst_install_all_t fn_install_all = NULL;
    fn_appinst_uninstall_t   fn_uninstall = NULL;
    fn_appinst_install_dir_t fn_install_dir = NULL;
    int did_init = 0;

    if (!job->is_remove) {
        job->last_step = "mkdir_write";
        if (mkdir(MEDIA_TILE_APP_DIR, 0755) != 0 && errno != EEXIST) {
            snprintf(step, sizeof(step), "mkdir_write");
            code = errno;
            snprintf(error, sizeof(error), "Failed creating %s (errno %d)", MEDIA_TILE_APP_DIR, errno);
            goto finish;
        }
        if (mkdir(MEDIA_TILE_SYS_DIR, 0755) != 0 && errno != EEXIST) {
            snprintf(step, sizeof(step), "mkdir_write");
            code = errno;
            snprintf(error, sizeof(error), "Failed creating %s (errno %d)", MEDIA_TILE_SYS_DIR, errno);
            goto finish;
        }
        int w1 = write_file_if_changed(MEDIA_TILE_PARAM_PATH,
                                       (const uint8_t *)MEDIA_TILE_PARAM_JSON,
                                       sizeof(MEDIA_TILE_PARAM_JSON) - 1);
        if (w1 != 0) {
            snprintf(step, sizeof(step), "mkdir_write");
            code = -w1;
            snprintf(error, sizeof(error), "Failed writing param.json (errno %d)", -w1);
            goto finish;
        }
        int w2 = write_file_if_changed(MEDIA_TILE_ICON_PATH, TILE_ICON_PNG, sizeof(TILE_ICON_PNG));
        if (w2 != 0) {
            snprintf(step, sizeof(step), "mkdir_write");
            code = -w2;
            snprintf(error, sizeof(error), "Failed writing icon0.png (errno %d)", -w2);
            goto finish;
        }
    }

    /* Native PS5 module load: sceKernelLoadStartModule + kernel_dynlib_handle fallback */
    job->last_step = "load_module";
    int mod_handle = sceKernelLoadStartModule("/system/common/lib/libSceAppInstUtil.sprx",
                                              0, NULL, 0, NULL, NULL);
    uint32_t khandle = 0;
    pid_t resolve_pid = -1;
    if (kernel_dynlib_handle(-1, "libSceAppInstUtil.sprx", &khandle) != 0 || khandle == 0) {
        resolve_pid = getpid();
        (void)kernel_dynlib_handle(resolve_pid, "libSceAppInstUtil.sprx", &khandle);
    }
    if (mod_handle <= 0) {
        if (khandle != 0) {
            mod_handle = (int)khandle;
        } else {
            if (job->is_remove) {
                /* Even if AppInstUtil failed to load, still clean up disk files on remove */
                unlink(MEDIA_TILE_PARAM_PATH);
                unlink(MEDIA_TILE_ICON_PATH);
                rmdir(MEDIA_TILE_SYS_DIR);
                rmdir(MEDIA_TILE_APP_DIR);
                ok = 1;
                installed = 0;
                code = 0;
                snprintf(step, sizeof(step), "done");
                snprintf(method, sizeof(method), "cleanup_only");
                goto finish;
            }
            snprintf(step, sizeof(step), "load_module");
            code = mod_handle;
            snprintf(error, sizeof(error), "sceKernelLoadStartModule(libSceAppInstUtil.sprx) failed (0x%08X)",
                     (unsigned int)mod_handle);
            goto finish;
        }
    }

    /* Resolve required AppInstUtil entry points */
    job->last_step = "resolve_syms";
    fn_init        = (fn_appinst_init_t)resolve_appinst_sym(mod_handle, resolve_pid, khandle, "sceAppInstUtilInitialize");
    fn_term        = (fn_appinst_term_t)resolve_appinst_sym(mod_handle, resolve_pid, khandle, "sceAppInstUtilTerminate");
    fn_install_all = (fn_appinst_install_all_t)resolve_appinst_sym(mod_handle, resolve_pid, khandle, "sceAppInstUtilAppInstallAll");
    fn_uninstall   = (fn_appinst_uninstall_t)resolve_appinst_sym(mod_handle, resolve_pid, khandle, "sceAppInstUtilAppUnInstall");

    if (khandle != 0) {
        intptr_t sym = kernel_dynlib_resolve(resolve_pid, khandle, "Wudg3Xe3heE");
        if (sym != 0 && sym != (intptr_t)-1) {
            fn_install_dir = (fn_appinst_install_dir_t)sym;
        }
    }

    if (!fn_init || (!job->is_remove && !fn_install_dir && !fn_install_all)) {
        snprintf(step, sizeof(step), "resolve_syms");
        code = -1;
        snprintf(error, sizeof(error), "Failed resolving AppInstUtil symbols (init=%d dir=%d all=%d)",
                 fn_init ? 1 : 0, fn_install_dir ? 1 : 0, fn_install_all ? 1 : 0);
        goto finish;
    }

    /* Initialize AppInstUtil session */
    job->last_step = "init";
    int irc = fn_init();
    if (irc != 0 && irc != APPINST_ERR_ALREADY_INITED) {
        snprintf(step, sizeof(step), "init");
        code = irc;
        snprintf(error, sizeof(error), "sceAppInstUtilInitialize failed (0x%08X)", (unsigned int)irc);
        goto finish;
    }
    did_init = 1;

    if (!job->is_remove) {
        int rc = -1;
        if (fn_install_dir) {
            job->last_step = "install_dir";
            snprintf(method, sizeof(method), "title_dir");
            snprintf(step, sizeof(step), "install_dir");
            rc = fn_install_dir(MEDIA_TILE_TITLE_ID, "/user/app/", NULL);
            if (rc != 0 && rc != APPINST_ERR_ALREADY_INSTALLED && fn_install_all) {
                job->last_step = "install_all";
                snprintf(method, sizeof(method), "install_all");
                snprintf(step, sizeof(step), "install_all");
                rc = fn_install_all(NULL);
            }
        } else {
            job->last_step = "install_all";
            snprintf(method, sizeof(method), "install_all");
            snprintf(step, sizeof(step), "install_all");
            rc = fn_install_all(NULL);
        }

        if (rc == 0 || rc == APPINST_ERR_ALREADY_INSTALLED) {
            ok = 1;
            installed = 1;
            code = 0;
            snprintf(step, sizeof(step), "done");
        } else {
            code = rc;
            snprintf(error, sizeof(error), "Media tile registration failed at %s (0x%08X)",
                     step, (unsigned int)rc);
        }
    } else {
        snprintf(method, sizeof(method), "uninstall");
        if (fn_uninstall) {
            job->last_step = "uninstall";
            snprintf(step, sizeof(step), "uninstall");
            (void)fn_uninstall(MEDIA_TILE_TITLE_ID);
        }
        unlink(MEDIA_TILE_PARAM_PATH);
        unlink(MEDIA_TILE_ICON_PATH);
        rmdir(MEDIA_TILE_SYS_DIR);
        rmdir(MEDIA_TILE_APP_DIR);
        ok = 1;
        installed = 0;
        code = 0;
        error[0] = '\0';
        snprintf(step, sizeof(step), "done");
    }

finish:
    if (did_init && fn_term) {
        job->last_step = "terminate";
        (void)fn_term();
    }

    pthread_mutex_lock(&g_media_tile_op_mu);
    g_media_tile_op_active = 0;
    pthread_mutex_unlock(&g_media_tile_op_mu);

    pthread_mutex_lock(&job->mu);
    job->ok = ok;
    job->installed = installed;
    job->code = code;
    snprintf(job->step, sizeof(job->step), "%s", step);
    snprintf(job->method, sizeof(job->method), "%s", method);
    snprintf(job->error, sizeof(job->error), "%s", error);
    job->done = 1;
    pthread_cond_signal(&job->cv);
    pthread_mutex_unlock(&job->mu);

    media_tile_job_release(job);
    return NULL;
}

static void send_media_tile_result(int client_fd, int http_status, const char *status_text,
                                   int ok, int installed, const char *step,
                                   const char *last_step, const char *method,
                                   int code, const char *error) {
    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb, "{\"ok\":%s,\"supported\":true,\"installed\":%s,\"step\":",
               ok ? "true" : "false", installed ? "true" : "false");
    sb_append_json_str(&sb, (step && step[0]) ? step : "unknown");
    sb_appendf(&sb, ",\"last_step\":");
    sb_append_json_str(&sb, (last_step && last_step[0]) ? last_step : ((step && step[0]) ? step : "unknown"));
    sb_appendf(&sb, ",\"method\":");
    sb_append_json_str(&sb, (method && method[0]) ? method : "none");
    sb_appendf(&sb, ",\"code\":%d,\"error\":", code);
    sb_append_json_str(&sb, error ? error : "");
    sb_appendf(&sb, "}");
    http_send_response(client_fd, http_status, status_text, "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

/* Pure stat() check + persisted setting + last startup/manual diagnostic (instant, zero AppInstUtil) */
static void handle_api_media_tile_status(int client_fd) {
    int installed = media_tile_files_present();
    int auto_install = 1;
    pthread_mutex_lock(&g_mutex);
    auto_install = g_settings.auto_install_media_tile ? 1 : 0;
    pthread_mutex_unlock(&g_mutex);

    media_tile_diag_t diag;
    pthread_mutex_lock(&g_media_tile_op_mu);
    diag = g_media_tile_diag;
    pthread_mutex_unlock(&g_media_tile_op_mu);

    strbuf_t sb;
    sb_init(&sb);
    sb_appendf(&sb,
               "{\"ok\":true,\"supported\":true,\"installed\":%s,\"title_id\":\"%s\","
               "\"url\":\"%s\",\"auto_install_media_tile\":%s",
               installed ? "true" : "false", MEDIA_TILE_TITLE_ID, MEDIA_TILE_URL,
               auto_install ? "true" : "false");
    if (diag.has_result) {
        sb_appendf(&sb, ",\"last_result\":{\"source\":");
        sb_append_json_str(&sb, diag.source);
        sb_appendf(&sb, ",\"ok\":%s,\"step\":", diag.ok ? "true" : "false");
        sb_append_json_str(&sb, diag.step);
        sb_appendf(&sb, ",\"last_step\":");
        sb_append_json_str(&sb, diag.last_step);
        sb_appendf(&sb, ",\"method\":");
        sb_append_json_str(&sb, diag.method);
        sb_appendf(&sb, ",\"code\":%d,\"error\":", diag.code);
        sb_append_json_str(&sb, diag.error);
        sb_appendf(&sb, "}");
    } else {
        sb_appendf(&sb, ",\"last_result\":null");
    }
    sb_appendf(&sb, "}");
    http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                       sb.data ? sb.data : "{}", sb.len);
    sb_free(&sb);
}

static int run_media_tile_op_core(int is_remove, const char *source,
                                  int *ok_out, int *installed_out, int *code_out,
                                  char *step_out, size_t step_sz,
                                  char *last_step_out, size_t last_step_sz,
                                  char *method_out, size_t method_sz,
                                  char *error_out, size_t error_sz) {
    pthread_mutex_lock(&g_media_tile_op_mu);
    if (g_media_tile_op_active) {
        pthread_mutex_unlock(&g_media_tile_op_mu);
        *ok_out = 0;
        *installed_out = media_tile_files_present();
        *code_out = -1;
        snprintf(step_out, step_sz, "busy");
        snprintf(last_step_out, last_step_sz, "busy");
        snprintf(method_out, method_sz, "none");
        snprintf(error_out, error_sz, "Another AppInstUtil operation is still running (reboot PS5 if wedged)");
        return 409;
    }
    g_media_tile_op_active = 1;
    pthread_mutex_unlock(&g_media_tile_op_mu);

    media_tile_job_t *job = (media_tile_job_t *)calloc(1, sizeof(*job));
    if (!job) {
        pthread_mutex_lock(&g_media_tile_op_mu);
        g_media_tile_op_active = 0;
        pthread_mutex_unlock(&g_media_tile_op_mu);
        *ok_out = 0;
        *installed_out = 0;
        *code_out = -1;
        snprintf(step_out, step_sz, "alloc");
        snprintf(last_step_out, last_step_sz, "alloc");
        snprintf(method_out, method_sz, "none");
        snprintf(error_out, error_sz, "Out of memory");
        return 500;
    }
    pthread_mutex_init(&job->mu, NULL);
    pthread_cond_init(&job->cv, NULL);
    job->refcount = 2;
    job->is_remove = is_remove;
    job->last_step = "spawn";

    pthread_t tid;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);
    int crc = pthread_create(&tid, &attr, media_tile_worker_fn, job);
    pthread_attr_destroy(&attr);
    if (crc != 0) {
        pthread_mutex_lock(&g_media_tile_op_mu);
        g_media_tile_op_active = 0;
        pthread_mutex_unlock(&g_media_tile_op_mu);
        job->refcount = 1;
        media_tile_job_release(job);
        *ok_out = 0;
        *installed_out = 0;
        *code_out = crc;
        snprintf(step_out, step_sz, "spawn");
        snprintf(last_step_out, last_step_sz, "spawn");
        snprintf(method_out, method_sz, "none");
        snprintf(error_out, error_sz, "Failed spawning AppInstUtil worker thread");
        return 500;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += MEDIA_TILE_TIMEOUT_SEC;

    int timed_out = 0;
    pthread_mutex_lock(&job->mu);
    while (!job->done) {
        int wrc = pthread_cond_timedwait(&job->cv, &job->mu, &ts);
        if (wrc == ETIMEDOUT) {
            timed_out = !job->done;
            break;
        }
    }
    const char *ls = job->last_step ? job->last_step : "unknown";
    if (!timed_out) {
        *ok_out = job->ok;
        *installed_out = job->installed;
        *code_out = job->code;
        snprintf(step_out, step_sz, "%s", job->step);
        snprintf(last_step_out, last_step_sz, "%s", ls);
        snprintf(method_out, method_sz, "%s", job->method);
        snprintf(error_out, error_sz, "%s", job->error);
    } else {
        *ok_out = 0;
        *installed_out = media_tile_files_present();
        *code_out = -1;
        snprintf(step_out, step_sz, "timeout");
        snprintf(last_step_out, last_step_sz, "%s", ls);
        snprintf(method_out, method_sz, "none");
        snprintf(error_out, error_sz, "AppInstUtil timed out at '%s' (12s)", ls);
    }
    pthread_mutex_unlock(&job->mu);
    media_tile_job_release(job);

    record_media_tile_diag(source, *ok_out, step_out, last_step_out, method_out, *code_out, error_out);
    if (timed_out) return 504;
    return *ok_out ? 200 : 500;
}

static void run_media_tile_op_isolated(int client_fd, int is_remove) {
    int ok = 0, installed = 0, code = 0;
    char step[48] = {0};
    char last_step[48] = {0};
    char method[32] = {0};
    char error[256] = {0};

    int http_code = run_media_tile_op_core(is_remove, "manual",
                                           &ok, &installed, &code,
                                           step, sizeof(step),
                                           last_step, sizeof(last_step),
                                           method, sizeof(method),
                                           error, sizeof(error));
    if (http_code == 200) {
        ps5_notify_always(is_remove ? "GTA VI Rewind: Removed from PS5 Media tab"
                                    : "GTA VI Rewind: Added to PS5 Media tab");
        send_media_tile_result(client_fd, 200, "OK", 1, installed, step, last_step, method, code, "");
    } else if (http_code == 504) {
        ps5_notify_always("GTA VI Rewind: Media tile timed out at %s", last_step);
        send_media_tile_result(client_fd, 504, "Gateway Timeout", 0, installed,
                               step, last_step, method, code, error);
    } else if (http_code == 409) {
        send_media_tile_result(client_fd, 409, "Conflict", 0, installed,
                               step, last_step, method, code, error);
    } else {
        ps5_notify_always("GTA VI Rewind: Media tile failed at %s (0x%08X)",
                          last_step, (unsigned int)code);
        send_media_tile_result(client_fd, 500, "Internal Server Error", 0, installed,
                               step, last_step, method, code, error);
    }
}

static void handle_api_media_tile_install(int client_fd) {
    run_media_tile_op_isolated(client_fd, 0);
}

static void handle_api_media_tile_remove(int client_fd) {
    run_media_tile_op_isolated(client_fd, 1);
}

static void *media_tile_startup_thread_fn(void *arg) {
    (void)arg;
    /* Skip AppInstUtil completely on subsequent boots if both files already match byte-for-byte */
    if (media_tile_files_up_to_date()) {
        return NULL;
    }

    int ok = 0, installed = 0, code = 0;
    char step[48] = {0};
    char last_step[48] = {0};
    char method[32] = {0};
    char error[256] = {0};

    int http_code = run_media_tile_op_core(0, "startup",
                                           &ok, &installed, &code,
                                           step, sizeof(step),
                                           last_step, sizeof(last_step),
                                           method, sizeof(method),
                                           error, sizeof(error));
    if (http_code == 200 && ok) {
        ps5_notify_always("GTA VI Rewind: Added to PS5 Media tab");
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Per-Connection Detached HTTP Client Thread
 * ------------------------------------------------------------------------- */

static void *client_thread_fn(void *arg) {
    int client_fd = (int)(intptr_t)arg;

    int nodelay = 1;
    int sndbuf = SOCK_SNDBUF_SIZE;
    setsockopt(client_fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

    struct timeval tv = { .tv_sec = 15, .tv_usec = 0 };
    setsockopt(client_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(client_fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char *req = (char *)malloc(MAX_HTTP_HDR + MAX_HTTP_BODY + 1);
    if (!req) {
        close(client_fd);
        return NULL;
    }

    size_t total_read = 0;
    char *hdr_end = NULL;
    while (total_read < MAX_HTTP_HDR) {
        ssize_t n = recv(client_fd, req + total_read, MAX_HTTP_HDR - total_read, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total_read += (size_t)n;
        req[total_read] = '\0';
        hdr_end = strstr(req, "\r\n\r\n");
        if (hdr_end) break;
    }

    if (!hdr_end) {
        free(req);
        close(client_fd);
        return NULL;
    }

    size_t hdr_len = (size_t)(hdr_end - req) + 4;
    uint64_t raw_content_len = 0;
    char host_hdr[128] = {0};
    const char *p = req;
    while (p < hdr_end) {
        const char *eol = strstr(p, "\r\n");
        if (!eol || eol > hdr_end) break;
        if (strncasecmp(p, "Content-Length:", 15) == 0) {
            raw_content_len = (uint64_t)strtoull(p + 15, NULL, 10);
        } else if (strncasecmp(p, "Host:", 5) == 0) {
            const char *v = p + 5;
            while (v < eol && (*v == ' ' || *v == '\t')) v++;
            size_t vlen = (size_t)(eol - v);
            while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t')) vlen--;
            if (vlen >= sizeof(host_hdr)) vlen = sizeof(host_hdr) - 1;
            memcpy(host_hdr, v, vlen);
            host_hdr[vlen] = '\0';
        }
        p = eol + 2;
    }

    char method[16] = {0};
    char target[1024] = {0};
    if (sscanf(req, "%15s %1023s", method, target) != 2) {
        http_send_json_msg(client_fd, 400, "Bad Request", 0, "Malformed HTTP request");
        free(req);
        close(client_fd);
        return NULL;
    }

    char *query = strchr(target, '?');
    if (query) {
        *query = '\0';
        query++;
    } else {
        query = "";
    }

    /* Streaming large binary upload endpoint: never buffer full body in RAM */
    if (strcmp(method, "POST") == 0 && strcmp(target, "/api/import-snapshot") == 0) {
        size_t init_body_len = (total_read > hdr_len) ? (total_read - hdr_len) : 0;
        handle_api_import_snapshot(client_fd, query, raw_content_len,
                                   (const uint8_t *)(req + hdr_len), init_body_len);
        free(req);
        close(client_fd);
        return NULL;
    }

    size_t content_len = (raw_content_len > MAX_HTTP_BODY) ? MAX_HTTP_BODY : (size_t)raw_content_len;
    while (total_read < hdr_len + content_len) {
        size_t want = (hdr_len + content_len) - total_read;
        ssize_t n = recv(client_fd, req + total_read, want, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        total_read += (size_t)n;
    }
    req[total_read] = '\0';

    const char *body = (total_read > hdr_len) ? (req + hdr_len) : "";

    int transferred_fd = 0;
    if (strcmp(method, "GET") == 0 && (strcmp(target, "/") == 0 || strcmp(target, "/index.html") == 0)) {
        http_send_response(client_fd, 200, "OK", "text/html; charset=utf-8",
                           WEBUI_HTML, sizeof(WEBUI_HTML) - 1);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/manifest.json") == 0) {
        http_send_response(client_fd, 200, "OK", "application/manifest+json; charset=utf-8",
                           PWA_MANIFEST_JSON, sizeof(PWA_MANIFEST_JSON) - 1);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/icon.svg") == 0) {
        http_send_response(client_fd, 200, "OK", "image/svg+xml; charset=utf-8",
                           PWA_ICON_SVG, sizeof(PWA_ICON_SVG) - 1);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/icon.png") == 0) {
        http_send_response(client_fd, 200, "OK", "image/png",
                           (const char *)TILE_ICON_PNG, sizeof(TILE_ICON_PNG));
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/pldmgr/payloads.json") == 0) {
        handle_pldmgr_payloads_json(client_fd, host_hdr);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/pldmgr/icons.json") == 0) {
        http_send_response(client_fd, 200, "OK", "application/json; charset=utf-8",
                           g_pldmgr_icons_json, g_pldmgr_icons_json_len);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/pldmgr/gta6-rewind.elf") == 0) {
        handle_pldmgr_elf(client_fd);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/status") == 0) {
        handle_api_status(client_fd);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/settings") == 0) {
        handle_api_get_settings(client_fd);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/download") == 0) {
        handle_api_download(client_fd, query);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/export-zip") == 0) {
        transferred_fd = dispatch_api_export_zip(client_fd, query);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/ram-dump") == 0) {
        handle_api_ram_dump(client_fd, query);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/ram-dmap-test") == 0) {
        handle_api_ram_dmap_test(client_fd);
    } else if (strcmp(method, "GET") == 0 && strcmp(target, "/api/media-tile/status") == 0) {
        handle_api_media_tile_status(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/media-tile/install") == 0) {
        handle_api_media_tile_install(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/media-tile/remove") == 0) {
        handle_api_media_tile_remove(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/test-toast") == 0) {
        handle_api_test_toast(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/ram-inject") == 0) {
        handle_api_ram_inject(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/ram-undo") == 0) {
        handle_api_ram_undo(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/ram-probe") == 0) {
        handle_api_ram_probe(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/ram-recheck") == 0) {
        handle_api_ram_recheck(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/snapshot") == 0) {
        handle_api_snapshot(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/restore") == 0) {
        handle_api_restore(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/undo") == 0) {
        handle_api_undo(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/fixperms") == 0) {
        handle_api_fixperms(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/pin") == 0) {
        handle_api_pin(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/rename") == 0) {
        handle_api_rename(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/delete") == 0) {
        handle_api_delete(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/prune") == 0) {
        handle_api_prune(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/usb-export-pinned") == 0) {
        handle_api_usb_export_pinned(client_fd);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/settings") == 0) {
        handle_api_settings(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 && strcmp(target, "/api/pause-toggle") == 0) {
        handle_api_pause_toggle(client_fd, query, body);
    } else if (strcmp(method, "POST") == 0 &&
               (strcmp(target, "/api/shutdown") == 0 || strcmp(target, "/api/terminate") == 0)) {
        handle_api_shutdown(client_fd, query, body);
    } else {
        http_send_json_msg(client_fd, 404, "Not Found", 0, "Endpoint not found");
    }

    free(req);
    if (!transferred_fd) close(client_fd);
    return NULL;
}

/* -------------------------------------------------------------------------
 * Single-Instance Graceful Self-Replace & PID File Management
 * ------------------------------------------------------------------------- */

static void stop_existing_daemon_if_running(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return;

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(HTTP_PORT);

    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int prc = poll(&pfd, 1, 400);
        if (prc <= 0) {
            close(fd);
            return;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            close(fd);
            return;
        }
    }

    if (flags >= 0) fcntl(fd, F_SETFL, flags);
    struct timeval tv = { .tv_sec = 0, .tv_usec = 500000 };
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    static const char req[] =
        "POST /api/shutdown?silent=1 HTTP/1.1\r\n"
        "Host: 127.0.0.1:18460\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n";
    (void)send_all_sock(fd, req, sizeof(req) - 1);

    char drain[256];
    (void)recv(fd, drain, sizeof(drain), 0);
    close(fd);
}

static void write_pid_file(void) {
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%d\n", (int)getpid());
    if (n > 0) {
        (void)write_bytes_atomic(PID_FILE, buf, (size_t)n);
    }
}

static void remove_own_pid_file(void) {
    FILE *f = fopen(PID_FILE, "r");
    if (!f) return;
    int stored_pid = 0;
    int ok = (fscanf(f, "%d", &stored_pid) == 1);
    fclose(f);
    if (ok && stored_pid == (int)getpid()) {
        unlink(PID_FILE);
    }
}

/* -------------------------------------------------------------------------
 * Signal Handling & Main Entry Point
 * ------------------------------------------------------------------------- */

static void on_shutdown_signal(int sig) {
    (void)sig;
    g_running = 0;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_shutdown_signal);
    signal(SIGINT, on_shutdown_signal);

    crc32_init_table();
    init_pldmgr_icons_json();

    /* 1. Single-instance lock with graceful self-replace on port 18460 */
    stop_existing_daemon_if_running();

    int srv_fd = -1;
    int bind_err = 0;
    int64_t deadline_ms = monotonic_ms() + SELF_REPLACE_WAIT_MS;

    for (;;) {
        srv_fd = socket(AF_INET, SOCK_STREAM, 0);
        if (srv_fd < 0) {
            perror("socket");
            return 1;
        }

        int reuse = 1;
        setsockopt(srv_fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse));
#ifdef SO_REUSEPORT
        setsockopt(srv_fd, SOL_SOCKET, SO_REUSEPORT, &reuse, sizeof(reuse));
#endif

        struct sockaddr_in addr;
        memset(&addr, 0, sizeof(addr));
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
        addr.sin_port = htons(HTTP_PORT);

        if (bind(srv_fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            bind_err = 0;
            break;
        }

        bind_err = errno;
        close(srv_fd);
        srv_fd = -1;

        if (bind_err == EADDRINUSE && monotonic_ms() < deadline_ms) {
            usleep(100000); /* wait 100ms for previous instance to release port */
            continue;
        }
        break;
    }

    if (srv_fd < 0) {
        if (bind_err == EADDRINUSE) {
            send_ps5_toast_raw("GTA6 Rewind: Port 18460 busy after self-replace wait", NULL);
            return 0;
        }
        errno = bind_err;
        perror("bind");
        return 1;
    }

    if (listen(srv_fd, 16) != 0) {
        perror("listen");
        close(srv_fd);
        return 1;
    }
    g_srv_fd = srv_fd;

    /* 2. Prepare storage directories, write PID file, and load persisted state */
    ensure_dir(BASE_DIR);
    ensure_dir(SNAPSHOTS_DIR);
    ensure_dir(MANUAL_SNAPSHOTS_DIR);
    ensure_dir(RAM_SNAPSHOTS_DIR);
    ensure_dir(PRE_RESTORE_DIR);
    write_pid_file();
    cleanup_tmp_in_dir(BASE_DIR);
    cleanup_tmp_in_dir(SNAPSHOTS_DIR);
    cleanup_tmp_in_dir(MANUAL_SNAPSHOTS_DIR);
    cleanup_tmp_in_dir(RAM_SNAPSHOTS_DIR);
    cleanup_tmp_in_dir(PRE_RESTORE_DIR);

    detect_ps5_ip();

    pid_t init_pid = 0;
    const char *init_method = "none";
    int init_running = is_game_running(&init_pid, &init_method) ? 1 : 0;

    pthread_mutex_lock(&g_ram_mutex);
    memset(&g_ram_watch, 0, sizeof(g_ram_watch));
    pthread_mutex_unlock(&g_ram_mutex);

    pthread_mutex_lock(&g_mutex);
    init_watcher_slots_locked();
    g_watcher.prev_game_running = init_running;
    if (init_running) g_watcher.last_save_activity_mono = monotonic_sec();
    load_settings_locked();
    load_undo_meta_locked();
    load_ram_undo_meta_locked();
    load_snapshots_locked();
    set_last_event_locked("Started v" APP_VERSION " (Live DMAP Rewind + ZIP Import/Export + Pause Alerts)");
    int init_paused = g_settings.auto_capture_paused;
    int init_auto_tile = g_settings.auto_install_media_tile;
    pthread_mutex_unlock(&g_mutex);

    /* 3. Launch disk watcher & live RAM watcher threads */
    pthread_t watcher_tid;
    pthread_t ram_watcher_tid;
    pthread_attr_t wattr;
    pthread_attr_init(&wattr);
    pthread_attr_setstacksize(&wattr, 256 * 1024);

    if (pthread_create(&watcher_tid, &wattr, watcher_thread_fn, NULL) != 0) {
        perror("pthread_create(watcher)");
        pthread_attr_destroy(&wattr);
        request_daemon_shutdown();
        return 1;
    }
    if (pthread_create(&ram_watcher_tid, &wattr, ram_watcher_thread_fn, NULL) != 0) {
        perror("pthread_create(ram_watcher)");
        g_running = 0;
        pthread_join(watcher_tid, NULL);
        pthread_attr_destroy(&wattr);
        request_daemon_shutdown();
        return 1;
    }
    pthread_attr_destroy(&wattr);

    ps5_notify_always("GTA VI Rewind v" APP_VERSION " active: http://%s:%d%s",
                      g_ps5_ip, HTTP_PORT, init_paused ? " (Auto-saves PAUSED)" : "");

    /* One-shot background startup auto-install of PS5 Media tab tile (non-blocking) */
    if (init_auto_tile) {
        pthread_t tile_tid;
        pthread_attr_t tattr;
        pthread_attr_init(&tattr);
        pthread_attr_setdetachstate(&tattr, PTHREAD_CREATE_DETACHED);
        pthread_attr_setstacksize(&tattr, 256 * 1024);
        (void)pthread_create(&tile_tid, &tattr, media_tile_startup_thread_fn, NULL);
        pthread_attr_destroy(&tattr);
    }

    /* 4. Accept loop spawning detached pthread per connection */
    pthread_attr_t cattr;
    pthread_attr_init(&cattr);
    pthread_attr_setdetachstate(&cattr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&cattr, 256 * 1024);

    while (g_running) {
        int lfd = g_srv_fd;
        if (lfd < 0) break;

        struct sockaddr_in cli_addr;
        socklen_t cli_len = sizeof(cli_addr);
        int cfd = accept(lfd, (struct sockaddr *)&cli_addr, &cli_len);
        if (cfd < 0) {
            if (!g_running || g_srv_fd < 0) break;
            if (errno == EINTR) continue;
            if (errno == EBADF || errno == EINVAL) break;
            usleep(100000);
            continue;
        }

        pthread_t ctid;
        if (pthread_create(&ctid, &cattr, client_thread_fn, (void *)(intptr_t)cfd) != 0) {
            close(cfd);
        }
    }

    pthread_attr_destroy(&cattr);
    if (g_srv_fd >= 0) {
        int fd = g_srv_fd;
        g_srv_fd = -1;
        close(fd);
    }

    pthread_join(watcher_tid, NULL);
    pthread_join(ram_watcher_tid, NULL);

    pthread_mutex_lock(&g_mutex);
    free(g_snaps);
    g_snaps = NULL;
    g_snap_count = 0;
    g_snap_cap = 0;
    pthread_mutex_unlock(&g_mutex);

    remove_own_pid_file();
    return 0;
}
