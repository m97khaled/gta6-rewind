/*
 * Build-time host tool: renders the 512x512 GTA VI Rewind Vice-City logo PNG
 * (matching root icon.svg) and writes both icon0.png and src/tile_icon_png.h.
 * Zero external build dependencies: dynamically loads system libz.so.1 for
 * standard zlib PNG IDAT compression.
 */
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define IMG_W 512
#define IMG_H 512

typedef int (*compress2_fn)(uint8_t *dest, unsigned long *destLen,
                            const uint8_t *source, unsigned long sourceLen, int level);

static uint32_t g_crc[256];

static void crc_init(void) {
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) c = (c & 1U) ? (0xEDB88320U ^ (c >> 1)) : (c >> 1);
        g_crc[i] = c;
    }
}

static uint32_t crc_calc(const uint8_t *buf, size_t len) {
    uint32_t c = 0xFFFFFFFFU;
    for (size_t i = 0; i < len; i++) c = g_crc[(c ^ buf[i]) & 0xFFU] ^ (c >> 8);
    return c ^ 0xFFFFFFFFU;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFU);
    p[1] = (uint8_t)((v >> 16) & 0xFFU);
    p[2] = (uint8_t)((v >> 8) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static float clampf(float v, float lo, float hi) {
    return v < lo ? lo : (v > hi ? hi : v);
}

static float smoothstep(float e0, float e1, float x) {
    float t = clampf((x - e0) / (e1 - e0), 0.0f, 1.0f);
    return t * t * (3.0f - 2.0f * t);
}

/* Signed distance to rounded rectangle centered at (cx, cy) with half-size (hx, hy) and radius r */
static float sd_round_box(float px, float py, float cx, float cy, float hx, float hy, float r) {
    float qx = fabsf(px - cx) - (hx - r);
    float qy = fabsf(py - cy) - (hy - r);
    float mx = qx > 0.0f ? qx : 0.0f;
    float my = qy > 0.0f ? qy : 0.0f;
    float m2 = qx > qy ? qx : qy;
    return sqrtf(mx * mx + my * my) + (m2 < 0.0f ? m2 : 0.0f) - r;
}

/* Distance to line segment (ax,ay)-(bx,by) */
static float dist_seg(float px, float py, float ax, float ay, float bx, float by) {
    float pax = px - ax, pay = py - ay;
    float bax = bx - ax, bay = by - ay;
    float denom = bax * bax + bay * bay;
    float h = denom > 1e-6f ? clampf((pax * bax + pay * bay) / denom, 0.0f, 1.0f) : 0.0f;
    float dx = pax - bax * h;
    float dy = pay - bay * h;
    return sqrtf(dx * dx + dy * dy);
}

/* Signed distance to convex polygon (CW or CCW) */
static float sd_poly(float px, float py, const float *vx, const float *vy, int n) {
    float d2 = 1e12f;
    float s = 1.0f;
    for (int i = 0, j = n - 1; i < n; j = i, i++) {
        float ex = vx[j] - vx[i], ey = vy[j] - vy[i];
        float wx = px - vx[i], wy = py - vy[i];
        float denom = ex * ex + ey * ey;
        float h = denom > 1e-6f ? clampf((wx * ex + wy * ey) / denom, 0.0f, 1.0f) : 0.0f;
        float bx = wx - ex * h, by = wy - ey * h;
        float cur = bx * bx + by * by;
        if (cur < d2) d2 = cur;
        int c1 = (py >= vy[i]);
        int c2 = (py < vy[j]);
        int c3 = (ex * wy > ey * wx);
        if ((c1 && c2 && c3) || (!c1 && !c2 && !c3)) s = -s;
    }
    return s * sqrtf(d2);
}

static void blend_over(float *dst_r, float *dst_g, float *dst_b,
                       float sr, float sg, float sb, float sa) {
    sa = clampf(sa, 0.0f, 1.0f);
    *dst_r = sr * sa + (*dst_r) * (1.0f - sa);
    *dst_g = sg * sa + (*dst_g) * (1.0f - sa);
    *dst_b = sb * sa + (*dst_b) * (1.0f - sa);
}

static void sample_pixel(float x, float y, float *out_r, float *out_g, float *out_b) {
    /* Base deep charcoal #0d1117 */
    float r = 13.0f / 255.0f;
    float g = 17.0f / 255.0f;
    float b = 23.0f / 255.0f;

    /* Subtle radial ambient glow behind emblem */
    float dx0 = x - 64.0f, dy0 = y - 64.0f;
    float radial = expf(-(dx0 * dx0 + dy0 * dy0) / (58.0f * 58.0f)) * 0.08f;
    float gt = clampf((x + y) / 256.0f, 0.0f, 1.0f);
    float vc_r = (255.0f * (1.0f - gt) + 0.0f * gt) / 255.0f;
    float vc_g = (59.0f  * (1.0f - gt) + 229.0f * gt) / 255.0f;
    float vc_b = (154.0f * (1.0f - gt) + 255.0f * gt) / 255.0f;
    blend_over(&r, &g, &b, vc_r, vc_g, vc_b, radial);

    const float aa = 0.35f;

    /* Outer subtle neon border rect x=5,y=5,w=118,h=118,rx=22,stroke=2.5,opacity=0.45 */
    float d_border = fabsf(sd_round_box(x, y, 64.0f, 64.0f, 59.0f, 59.0f, 22.0f)) - 1.25f;
    float a_border = (1.0f - smoothstep(-aa, aa, d_border)) * 0.48f;
    blend_over(&r, &g, &b, vc_r, vc_g, vc_b, a_border);

    /* Rewind circular arc: center (64,64), radius 38, from (-135 deg) clockwise to (+165 deg), stroke=9 */
    float ang = atan2f(y - 64.0f, x - 64.0f); /* -pi..pi; 0 is +x, +pi/2 is +y */
    float rad = sqrtf(dx0 * dx0 + dy0 * dy0);
    /* Gap is between +165 deg (2.8798 rad) and -135 deg (-2.3562 rad, i.e. +225 deg) */
    float a_start = -135.0f * (3.14159265f / 180.0f);
    float a_end   =  165.0f * (3.14159265f / 180.0f);
    float d_arc;
    if (ang >= a_start && ang <= a_end) {
        d_arc = fabsf(rad - 38.0f) - 4.5f;
    } else {
        float sx = 64.0f + 38.0f * cosf(a_start), sy = 64.0f + 38.0f * sinf(a_start);
        float ex = 64.0f + 38.0f * cosf(a_end),   ey = 64.0f + 38.0f * sinf(a_end);
        float ds = sqrtf((x - sx) * (x - sx) + (y - sy) * (y - sy));
        float de = sqrtf((x - ex) * (x - ex) + (y - ey) * (y - ey));
        d_arc = (ds < de ? ds : de) - 4.5f;
    }
    float a_arc = 1.0f - smoothstep(-aa, aa, d_arc);
    blend_over(&r, &g, &b, vc_r, vc_g, vc_b, a_arc);

    /* Arrowhead triangle: (25,49), (30,26), (48,44) fill #ff3b9a */
    const float ax[3] = {25.0f, 30.0f, 48.0f};
    const float ay[3] = {49.0f, 26.0f, 44.0f};
    float d_arr = sd_poly(x, y, ax, ay, 3);
    float a_arr = 1.0f - smoothstep(-aa, aa, d_arr);
    blend_over(&r, &g, &b, 255.0f / 255.0f, 59.0f / 255.0f, 154.0f / 255.0f, a_arr);

    /* Bold geometric "VI" centered around x=65, y=49..75 in crisp #f8fafc */
    float dv1 = dist_seg(x, y, 47.0f, 49.0f, 56.8f, 75.0f) - 3.3f;
    float dv2 = dist_seg(x, y, 66.6f, 49.0f, 56.8f, 75.0f) - 3.3f;
    float di1 = sd_round_box(x, y, 76.5f, 62.0f, 3.4f, 13.4f, 0.8f);
    float d_vi = dv1;
    if (dv2 < d_vi) d_vi = dv2;
    if (di1 < d_vi) d_vi = di1;
    /* Clean flat top/bottom trim on V legs */
    if (x < 70.0f) {
        if (y < 48.6f) {
            float dt = 48.6f - y;
            if (dt > d_vi) d_vi = dt;
        }
        if (y > 75.4f) {
            float db = y - 75.4f;
            if (db > d_vi) d_vi = db;
        }
    }
    float a_vi = 1.0f - smoothstep(-aa, aa, d_vi);
    blend_over(&r, &g, &b, 248.0f / 255.0f, 250.0f / 255.0f, 252.0f / 255.0f, a_vi);

    /* Checkpoint diamond: (64,86), (70,92), (64,98), (58,92) */
    const float dmx[4] = {64.0f, 70.0f, 64.0f, 58.0f};
    const float dmy[4] = {86.0f, 92.0f, 98.0f, 92.0f};
    float d_dia = sd_poly(x, y, dmx, dmy, 4);
    float a_dia = 1.0f - smoothstep(-aa, aa, d_dia);
    blend_over(&r, &g, &b, vc_r, vc_g, vc_b, a_dia);

    *out_r = r;
    *out_g = g;
    *out_b = b;
}

static int write_chunk(FILE *f, const char type[4], const uint8_t *data, uint32_t len) {
    uint8_t hdr[8];
    put_be32(hdr, len);
    memcpy(hdr + 4, type, 4);
    if (fwrite(hdr, 1, 8, f) != 8) return -1;
    if (len > 0 && fwrite(data, 1, len, f) != len) return -1;

    uint8_t *crc_buf = (uint8_t *)malloc(4 + len);
    if (!crc_buf) return -1;
    memcpy(crc_buf, type, 4);
    if (len > 0) memcpy(crc_buf + 4, data, len);
    uint32_t c = crc_calc(crc_buf, 4 + len);
    free(crc_buf);

    uint8_t cbe[4];
    put_be32(cbe, c);
    return (fwrite(cbe, 1, 4, f) == 4) ? 0 : -1;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <out.png> <out_header.h>\n", argv[0]);
        return 1;
    }

    void *zlib_h = dlopen("libz.so.1", RTLD_LAZY);
    if (!zlib_h) {
        fprintf(stderr, "Failed loading libz.so.1: %s\n", dlerror());
        return 1;
    }
    compress2_fn p_compress2 = (compress2_fn)dlsym(zlib_h, "compress2");
    if (!p_compress2) {
        fprintf(stderr, "Failed finding compress2 in libz.so.1\n");
        return 1;
    }

    crc_init();

    size_t stride = 1 + IMG_W * 4;
    size_t raw_len = stride * IMG_H;
    uint8_t *raw = (uint8_t *)malloc(raw_len);
    if (!raw) return 1;

    /* 2x2 supersampled rendering in 128x128 SVG coordinate space */
    for (int py = 0; py < IMG_H; py++) {
        uint8_t *row = raw + (size_t)py * stride;
        row[0] = 1; /* PNG Sub filter for much tighter compression */
        uint8_t prev[4] = {0, 0, 0, 0};
        for (int px = 0; px < IMG_W; px++) {
            float sr = 0.0f, sg = 0.0f, sb = 0.0f;
            for (int sy = 0; sy < 2; sy++) {
                for (int sx = 0; sx < 2; sx++) {
                    float ux = ((float)px + 0.25f + 0.5f * (float)sx) * (128.0f / (float)IMG_W);
                    float uy = ((float)py + 0.25f + 0.5f * (float)sy) * (128.0f / (float)IMG_H);
                    float rr, gg, bb;
                    sample_pixel(ux, uy, &rr, &gg, &bb);
                    sr += rr; sg += gg; sb += bb;
                }
            }
            uint8_t cur[4] = {
                (uint8_t)clampf(sr * 0.25f * 255.0f + 0.5f, 0.0f, 255.0f),
                (uint8_t)clampf(sg * 0.25f * 255.0f + 0.5f, 0.0f, 255.0f),
                (uint8_t)clampf(sb * 0.25f * 255.0f + 0.5f, 0.0f, 255.0f),
                255U
            };
            uint8_t *dst = row + 1 + px * 4;
            dst[0] = (uint8_t)(cur[0] - prev[0]);
            dst[1] = (uint8_t)(cur[1] - prev[1]);
            dst[2] = (uint8_t)(cur[2] - prev[2]);
            dst[3] = (uint8_t)(cur[3] - prev[3]);
            memcpy(prev, cur, 4);
        }
    }

    unsigned long comp_cap = (unsigned long)(raw_len + raw_len / 100 + 64);
    uint8_t *comp = (uint8_t *)malloc(comp_cap);
    if (!comp) { free(raw); return 1; }
    unsigned long comp_len = comp_cap;
    if (p_compress2(comp, &comp_len, raw, (unsigned long)raw_len, 9) != 0) {
        fprintf(stderr, "zlib compress2 failed\n");
        free(raw); free(comp);
        return 1;
    }
    free(raw);

    FILE *pf = fopen(argv[1], "wb");
    if (!pf) { free(comp); return 1; }
    static const uint8_t png_sig[8] = {137, 80, 78, 71, 13, 10, 26, 10};
    fwrite(png_sig, 1, 8, pf);

    uint8_t ihdr[13];
    put_be32(ihdr + 0, IMG_W);
    put_be32(ihdr + 4, IMG_H);
    ihdr[8]  = 8; /* bit depth */
    ihdr[9]  = 6; /* RGBA */
    ihdr[10] = 0; /* deflate */
    ihdr[11] = 0; /* filter */
    ihdr[12] = 0; /* non-interlaced */
    write_chunk(pf, "IHDR", ihdr, 13);
    write_chunk(pf, "IDAT", comp, (uint32_t)comp_len);
    write_chunk(pf, "IEND", NULL, 0);
    fclose(pf);
    free(comp);

    /* Read written PNG back and emit embedded C header */
    pf = fopen(argv[1], "rb");
    if (!pf) return 1;
    fseek(pf, 0, SEEK_END);
    long png_sz = ftell(pf);
    fseek(pf, 0, SEEK_SET);
    uint8_t *png_bytes = (uint8_t *)malloc((size_t)png_sz);
    if (!png_bytes || fread(png_bytes, 1, (size_t)png_sz, pf) != (size_t)png_sz) {
        fclose(pf); free(png_bytes); return 1;
    }
    fclose(pf);

    FILE *hf = fopen(argv[2], "wb");
    if (!hf) { free(png_bytes); return 1; }
    fprintf(hf, "#ifndef GTA6_REWIND_TILE_ICON_PNG_H\n#define GTA6_REWIND_TILE_ICON_PNG_H\n\n#include <stdint.h>\n\n");
    fprintf(hf, "static const uint8_t TILE_ICON_PNG[%ld] = {\n", png_sz);
    for (long i = 0; i < png_sz; i++) {
        if ((i % 16) == 0) fprintf(hf, "  ");
        fprintf(hf, "0x%02x%s", png_bytes[i], (i + 1 < png_sz) ? "," : "");
        if ((i % 16) == 15 || i + 1 == png_sz) fprintf(hf, "\n");
    }
    fprintf(hf, "};\n\n#endif /* GTA6_REWIND_TILE_ICON_PNG_H */\n");
    fclose(hf);
    free(png_bytes);

    printf("Generated %s (%ld bytes, %dx%d PNG) & %s\n", argv[1], png_sz, IMG_W, IMG_H, argv[2]);
    return 0;
}
