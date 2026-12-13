/* Line-based test driver for the SLH-DSA-SHA2-128s test build (make test-slhdsa, used by test/test_slhdsa.py).
 * Built only with -DSHRINCS_SLH_DSA_128S. One command per line on stdin, hex arguments, "-" for an empty value:
 *   keygen <sk_seed> <sk_prf> <pk_seed>      -> sk pk
 *   sign <sk> <msg> <ctx> <addrnd|->         -> signature ("-": deterministic)
 *   verify <pk> <msg> <ctx> <sig>            -> 1 or 0
 * Errors print "ERR <code>".
 * Copyright (c) 2026 21 Fruits. MIT License.
 */
#include "shrincs.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SHRINCS_SLH_DSA_128S
#error "build with -DSHRINCS_SLH_DSA_128S"
#endif

#define MAXLINE (128 * 1024)

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static long unhex(uint8_t *out, size_t cap, const char *s)
{
    size_t n = strlen(s);
    if (strcmp(s, "-") == 0) return 0;
    if (n % 2 || n / 2 > cap) return -1;
    for (size_t i = 0; i < n / 2; i++) {
        int h = hexval(s[2 * i]), l = hexval(s[2 * i + 1]);
        if (h < 0 || l < 0) return -1;
        out[i] = (uint8_t)(h << 4 | l);
    }
    return (long)(n / 2);
}

static void puthex(const uint8_t *p, size_t n)
{
    for (size_t i = 0; i < n; i++) printf("%02x", p[i]);
}

static char line[MAXLINE];
static uint8_t a[MAXLINE / 2], b[MAXLINE / 2], c[MAXLINE / 2], d[MAXLINE / 2], sig[16384];

int main(void)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    while (fflush(stdout) == 0 && fgets(line, sizeof line, stdin)) {   /* _IOLBF is full buffering on Windows */
        char *tok[5] = {0};
        int nt = 0;
        for (char *t = strtok(line, " \t\r\n"); t && nt < 5; t = strtok(NULL, " \t\r\n")) tok[nt++] = t;
        if (nt == 0) continue;
        if (!strcmp(tok[0], "keygen") && nt == 4) {
            uint8_t sk[64], pk[32];
            if (unhex(a, sizeof a, tok[1]) != 16 || unhex(b, sizeof b, tok[2]) != 16 ||
                unhex(c, sizeof c, tok[3]) != 16) { puts("ERR arg"); continue; }
            shrincs_slhdsa_keygen(sk, pk, a, b, c);
            puthex(sk, sizeof sk); putchar(' '); puthex(pk, sizeof pk); putchar('\n');
        } else if (!strcmp(tok[0], "sign") && nt == 5) {
            long nm, nc, nr;
            if (unhex(a, sizeof a, tok[1]) != 64 || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (nr = unhex(d, sizeof d, tok[4])) < 0 ||
                (nr != 0 && nr != 16)) { puts("ERR arg"); continue; }
            int r = shrincs_slhdsa_sign(sig, a, b, (size_t)nm, c, (size_t)nc, nr ? d : NULL);
            if (r) { printf("ERR %d\n", r); continue; }
            puthex(sig, shrincs_slhdsa_sig_bytes()); putchar('\n');
        } else if (!strcmp(tok[0], "verify") && nt == 5) {
            long nm, nc, ns;
            if (unhex(a, sizeof a, tok[1]) != 32 || (nm = unhex(b, sizeof b, tok[2])) < 0 ||
                (nc = unhex(c, sizeof c, tok[3])) < 0 || (ns = unhex(d, sizeof d, tok[4])) < 0) {
                puts("ERR arg"); continue;
            }
            printf("%d\n", shrincs_slhdsa_verify(a, b, (size_t)nm, c, (size_t)nc, d, (size_t)ns));
        } else {
            puts("ERR cmd");
        }
    }
    return 0;
}
