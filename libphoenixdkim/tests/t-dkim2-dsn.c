/*
**  t-dkim2-dsn.c -- DKIM2 Delivery Status Notification tests (Section 12).
**
**  Self-contained, like t-dkim2-unit: it generates its own keys and verifies
**  against an in-process DNS fixture.  Mirrors the reference brong/t/dsn.t:
**  the one-instance/one-signature invariant, the multipart/report structure
**  with report-type, a generated DSN that verifies pass, propagation that
**  re-addresses to the upstream mf= and stays verifiable, and the strict
**  alignment predicate accepting/rejecting.
*/

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#include <openssl/evp.h>
#include <openssl/x509.h>

#include "base64.h"
#include "dkim2-crypto.h"
#include "dkim2-dns.h"
#include "dkim2-dsn.h"
#include "dkim2-eml.h"
#include "dkim2-header.h"
#include "dkim2-sign.h"
#include "dkim2-verify.h"

/* ── key / DNS helpers (as in t-dkim2-unit) ──────────────────────────────── */

static EVP_PKEY *
genkey(int id, int bits)
{
	EVP_PKEY_CTX *c = EVP_PKEY_CTX_new_id(id, NULL);
	EVP_PKEY *k = NULL;

	assert(c != NULL);
	assert(EVP_PKEY_keygen_init(c) == 1);
	if (bits != 0)
		assert(EVP_PKEY_CTX_set_rsa_keygen_bits(c, bits) > 0);
	assert(EVP_PKEY_keygen(c, &k) == 1);
	EVP_PKEY_CTX_free(c);
	return k;
}

static char *
b64(const unsigned char *d, size_t n)
{
	size_t cap = 4 * ((n + 2) / 3) + 1;
	unsigned char *tmp = malloc(n > 0 ? n : 1);
	char *o = malloc(cap);
	int e;

	assert(tmp != NULL && o != NULL);
	memcpy(tmp, d, n);
	e = dkim_base64_encode(tmp, n, (u_char *) o, cap);
	free(tmp);
	assert(e >= 0);
	o[e] = '\0';
	return o;
}

static char *
pubp(EVP_PKEY *k, dkim2_alg_t a)
{
	if (a == DKIM2_ALG_RSA_SHA256)
	{
		unsigned char *d = NULL;
		int n = i2d_PUBKEY(k, &d);
		char *r;

		assert(n > 0);
		r = b64(d, (size_t) n);
		OPENSSL_free(d);
		return r;
	}
	else
	{
		unsigned char raw[32];
		size_t l = sizeof raw;

		assert(EVP_PKEY_get_raw_public_key(k, raw, &l) == 1 && l == 32);
		return b64(raw, 32);
	}
}

static struct { char *q; char *rec; } ZONE[8];
static int ZN;

static char *
zone_lookup(void *ctx, const char *q, dkim2_dns_status_t *status)
{
	int i;

	(void) ctx;
	for (i = 0; i < ZN; i++)
		if (strcmp(ZONE[i].q, q) == 0)
		{
			*status = DKIM2_DNS_OK;
			return strdup(ZONE[i].rec);
		}
	*status = DKIM2_DNS_NOKEY;
	return NULL;
}

static void
zone_add(const char *q, EVP_PKEY *k, dkim2_alg_t a)
{
	char *p = pubp(k, a);
	char rec[4096];

	snprintf(rec, sizeof rec, "v=DKIM1; k=%s; p=%s",
	         a == DKIM2_ALG_RSA_SHA256 ? "rsa" : "ed25519", p);
	ZONE[ZN].q = strdup(q);
	ZONE[ZN].rec = strdup(rec);
	ZN++;
	free(p);
}

static void
zone_reset(void)
{
	for (ZN--; ZN >= 0; ZN--)
	{
		free(ZONE[ZN].q);
		free(ZONE[ZN].rec);
	}
	ZN = 0;
}

/* ── signing helpers ─────────────────────────────────────────────────────── */

static void
sign_hop(const char *domain, const char *selector, EVP_PKEY *key,
         dkim2_alg_t alg, const char *mf, const char *const *rt, size_t nrt,
         const char *const *hdrs, size_t nh, const char *body,
         char **mi, char **sig)
{
	dkim2_sign_params_t p;

	memset(&p, 0, sizeof p);
	p.sp_domain = domain;
	p.sp_selector = selector;
	p.sp_key = key;
	p.sp_alg = alg;
	p.sp_mf = mf;
	p.sp_rt = rt;
	p.sp_rt_count = nrt;
	assert(dkim2_sign(&p, hdrs, nh, body, strlen(body), mi, sig) == 0);
}

static void
sign_mod(const char *domain, const char *selector, EVP_PKEY *key,
         dkim2_alg_t alg, const char *mf, const char *const *rt, size_t nrt,
         const char *const *cur_h, size_t cur_nh, const char *cur_b,
         const char *const *orig_h, size_t orig_nh, const char *orig_b,
         char **mi, char **sig)
{
	dkim2_sign_params_t p;

	memset(&p, 0, sizeof p);
	p.sp_domain = domain;
	p.sp_selector = selector;
	p.sp_key = key;
	p.sp_alg = alg;
	p.sp_mf = mf;
	p.sp_rt = rt;
	p.sp_rt_count = nrt;
	p.sp_orig_headers = orig_h;
	p.sp_orig_nheaders = orig_nh;
	p.sp_orig_body = orig_b;
	p.sp_orig_bodylen = strlen(orig_b);
	assert(dkim2_sign(&p, cur_h, cur_nh, cur_b, strlen(cur_b), mi, sig) == 0);
}

/* ── message assembly / inspection ───────────────────────────────────────── */

/* Join header fields (each "Name: value", no CRLF) + blank line + body. */
static char *
build_msg(const char *const *fields, size_t nf, const char *body, size_t *len)
{
	size_t total = 0, off = 0, i;
	char *out;

	for (i = 0; i < nf; i++)
		total += strlen(fields[i]) + 2;
	total += 2 + strlen(body);
	out = malloc(total + 1);
	assert(out != NULL);
	for (i = 0; i < nf; i++)
	{
		memcpy(out + off, fields[i], strlen(fields[i]));
		off += strlen(fields[i]);
		out[off++] = '\r';
		out[off++] = '\n';
	}
	out[off++] = '\r';
	out[off++] = '\n';
	memcpy(out + off, body, strlen(body));
	off += strlen(body);
	out[off] = '\0';
	*len = off;
	return out;
}

static int
field_is(const char *field, const char *name)
{
	const char *colon = strchr(field, ':');
	size_t nl;

	if (colon == NULL)
		return 0;
	nl = (size_t) (colon - field);
	while (nl > 0 && (field[nl - 1] == ' ' || field[nl - 1] == '\t'))
		nl--;
	return nl == strlen(name) && strncasecmp(field, name, nl) == 0;
}

/* Count Message-Instance and DKIM2-Signature fields in a raw message. */
static void
count_chain(const char *raw, size_t len, int *nmi, int *nsig)
{
	dkim2_eml_t *eml = dkim2_eml_parse(raw, len);
	size_t i;

	*nmi = *nsig = 0;
	assert(eml != NULL);
	for (i = 0; i < eml->em_nheaders; i++)
	{
		if (field_is(eml->em_headers[i], "message-instance"))
			(*nmi)++;
		else if (field_is(eml->em_headers[i], "dkim2-signature"))
			(*nsig)++;
	}
	dkim2_eml_free(eml);
}

/* Verify a raw message's own DKIM2 chain against the fixture zone. */
static dkim2_vstate_t
verify_raw(const char *raw, size_t len)
{
	dkim2_eml_t *eml = dkim2_eml_parse(raw, len);
	dkim2_verify_opts_t vo;
	dkim2_verify_result_t r;
	dkim2_vstate_t st;

	assert(eml != NULL);
	memset(&vo, 0, sizeof vo);
	vo.vo_dns_txt = zone_lookup;
	memset(&r, 0, sizeof r);
	assert(dkim2_verify((const char *const *) eml->em_headers,
	                    eml->em_nheaders, eml->em_body, eml->em_bodylen,
	                    &vo, &r) == 0);
	st = r.vr_state;
	dkim2_verify_result_clear(&r);
	dkim2_eml_free(eml);
	return st;
}

/* ── tests ───────────────────────────────────────────────────────────────── */

static void
test_align(void)
{
	assert(dkim2_dsn_align("dest.example", "dest.example"));
	assert(dkim2_dsn_align("mx.dest.example", "dest.example"));	/* subdomain */
	assert(!dkim2_dsn_align("dest.example", "mx.dest.example"));	/* above */
	assert(!dkim2_dsn_align("other.example", "dest.example"));
	assert(!dkim2_dsn_align("notdest.example", "dest.example"));	/* label boundary */
	assert(dkim2_dsn_align("DEST.example", "dest.EXAMPLE"));		/* case */
	assert(!dkim2_dsn_align(NULL, "dest.example"));
}

static void
test_generate(dkim2_alg_t alg, int bits)
{
	int id = alg == DKIM2_ALG_RSA_SHA256 ? EVP_PKEY_RSA : EVP_PKEY_ED25519;
	EVP_PKEY *k1 = genkey(id, bits);	/* originator */
	EVP_PKEY *kd = genkey(id, bits);	/* DSN signer (recipient domain) */
	const char *from = "From: Alice <alice@example.com>";
	const char *to = "To: bob@dest.example";
	const char *subj = "Subject: hi";
	const char *date = "Date: Mon, 23 Jun 2026 00:00:00 +0000";
	const char *body = "Hello there.\r\n";
	const char *rt1[] = { "<bob@dest.example>" };
	char *mi = NULL, *sig = NULL, *inbound, *dsn = NULL, *send_to = NULL;
	size_t inlen, dsnlen = 0;
	dkim2_sign_params_t sp;
	dkim2_dsn_params_t dp;
	dkim2_verify_result_t ar;
	int nmi, nsig;

	ZN = 0;
	zone_add("s1._domainkey.example.com", k1, alg);
	zone_add("sd._domainkey.dest.example", kd, alg);

	/* originator-signed inbound message */
	{
		const char *h0[] = { from, to, subj, date };

		sign_hop("example.com", "s1", k1, alg, "<alice@example.com>", rt1, 1,
		         h0, 4, body, &mi, &sig);
	}
	{
		const char *fields[] = { from, to, subj, date, mi, sig };

		inbound = build_msg(fields, 6, body, &inlen);
	}

	/* generate a DSN: signer d= aligns with the rt= domain (dest.example) */
	memset(&sp, 0, sizeof sp);
	sp.sp_domain = "dest.example";
	sp.sp_selector = "sd";
	sp.sp_key = kd;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";
	memset(&dp, 0, sizeof dp);
	dp.dp_reason = "mailbox full";

	assert(dkim2_dsn_generate(inbound, inlen, &dp, &sp, &dsn, &dsnlen,
	                          &send_to) == 0);
	assert(dsn != NULL && dsnlen > 0);

	/* one Message-Instance, one DKIM2-Signature */
	count_chain(dsn, dsnlen, &nmi, &nsig);
	assert(nmi == 1 && nsig == 1);

	/* multipart/report with report-type, and the three expected part types */
	assert(strstr(dsn, "multipart/report") != NULL);
	assert(strstr(dsn, "report-type=delivery-status") != NULL);
	assert(strstr(dsn, "message/delivery-status") != NULL);
	assert(strstr(dsn, "message/rfc822") != NULL);
	assert(strstr(dsn, "mailbox full") != NULL);

	/* the DSN's own chain verifies, and it is addressed back to the sender */
	assert(verify_raw(dsn, dsnlen) == DKIM2_V_PASS);
	assert(send_to != NULL && strcmp(send_to, "<alice@example.com>") == 0);

	/* inbound authentication: embedded chain verifies + d=/rt= alignment */
	memset(&ar, 0, sizeof ar);
	{
		dkim2_verify_opts_t vo;

		memset(&vo, 0, sizeof vo);
		vo.vo_dns_txt = zone_lookup;
		assert(dkim2_dsn_authenticate(dsn, dsnlen, &vo, &ar) == 0);
		assert(ar.vr_state == DKIM2_V_PASS);
		dkim2_verify_result_clear(&ar);
	}

	free(mi);
	free(sig);
	free(inbound);
	free(dsn);
	free(send_to);
	EVP_PKEY_free(k1);
	EVP_PKEY_free(kd);
	zone_reset();
}

static void
test_generate_misalign(dkim2_alg_t alg, int bits)
{
	int id = alg == DKIM2_ALG_RSA_SHA256 ? EVP_PKEY_RSA : EVP_PKEY_ED25519;
	EVP_PKEY *k1 = genkey(id, bits);
	EVP_PKEY *kx = genkey(id, bits);
	const char *from = "From: Alice <alice@example.com>";
	const char *to = "To: bob@dest.example";
	const char *subj = "Subject: hi";
	const char *body = "Hello there.\r\n";
	const char *rt1[] = { "<bob@dest.example>" };
	char *mi = NULL, *sig = NULL, *inbound, *dsn = NULL;
	size_t inlen, dsnlen = 0;
	dkim2_sign_params_t sp;

	ZN = 0;
	{
		const char *h0[] = { from, to, subj };

		sign_hop("example.com", "s1", k1, alg, "<alice@example.com>", rt1, 1,
		         h0, 3, body, &mi, &sig);
	}
	{
		const char *fields[] = { from, to, subj, mi, sig };

		inbound = build_msg(fields, 5, body, &inlen);
	}

	/* d=other.example does NOT align with rt= domain dest.example -> refuse */
	memset(&sp, 0, sizeof sp);
	sp.sp_domain = "other.example";
	sp.sp_selector = "sx";
	sp.sp_key = kx;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";
	assert(dkim2_dsn_generate(inbound, inlen, NULL, &sp, &dsn, &dsnlen,
	                          NULL) == -1);
	assert(dsn == NULL);

	free(mi);
	free(sig);
	free(inbound);
	EVP_PKEY_free(k1);
	EVP_PKEY_free(kx);
	zone_reset();
}

static void
test_propagate(dkim2_alg_t alg, int bits)
{
	int id = alg == DKIM2_ALG_RSA_SHA256 ? EVP_PKEY_RSA : EVP_PKEY_ED25519;
	EVP_PKEY *k1 = genkey(id, bits);	/* originator example.com */
	EVP_PKEY *k2 = genkey(id, bits);	/* forwarder fwd.example */
	EVP_PKEY *kd = genkey(id, bits);	/* final MTA dest.example */
	const char *from = "From: Alice <alice@example.com>";
	const char *to = "To: list@fwd.example";
	const char *date = "Date: Mon, 23 Jun 2026 00:00:00 +0000";
	const char *subj0 = "Subject: Hi";
	const char *subj1 = "Subject: [list] Hi";
	const char *body0 = "Hello\r\nBye\r\n";
	const char *body1 = "Hello\r\nBye\r\n--\r\nsent via list\r\n";
	/* originator -> forwarder; forwarder -> final */
	const char *rt1[] = { "<list@fwd.example>" };
	const char *rt2[] = { "<bob@dest.example>" };
	char *mi1 = NULL, *sig1 = NULL, *mi2 = NULL, *sig2 = NULL;
	char *fwded, *dsn = NULL, *dsn_send = NULL;
	char *prop = NULL, *upstream = NULL;
	size_t fwdlen, dsnlen = 0, proplen = 0;
	dkim2_sign_params_t sp;
	int nmi, nsig;

	ZN = 0;
	zone_add("s1._domainkey.example.com", k1, alg);
	zone_add("s2._domainkey.fwd.example", k2, alg);

	/* originator signs m=1 */
	{
		const char *h0[] = { from, to, subj0, date };

		sign_hop("example.com", "s1", k1, alg, "<alice@example.com>", rt1, 1,
		         h0, 4, body0, &mi1, &sig1);
	}
	/* forwarder modifies subject + footer and re-signs (adds m=2 + recipe) */
	{
		const char *orig[] = { from, to, subj0, date, mi1, sig1 };
		const char *cur[] = { from, to, subj1, date, mi1, sig1 };

		sign_mod("fwd.example", "s2", k2, alg, "<bounce@fwd.example>", rt2, 1,
		         cur, 6, body1, orig, 6, body0, &mi2, &sig2);
		assert(strstr(mi2, "r=") != NULL && strstr(mi2, "m=2") != NULL);
	}
	{
		const char *fields[] = { from, to, subj1, date, mi1, sig1, mi2, sig2 };

		fwded = build_msg(fields, 8, body1, &fwdlen);
	}
	assert(verify_raw(fwded, fwdlen) == DKIM2_V_PASS);

	/* final MTA bounces it: generate a DSN (d=dest.example aligns rt2) */
	memset(&sp, 0, sizeof sp);
	sp.sp_domain = "dest.example";
	sp.sp_selector = "sd";
	sp.sp_key = kd;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";
	assert(dkim2_dsn_generate(fwded, fwdlen, NULL, &sp, &dsn, &dsnlen,
	                          &dsn_send) == 0);
	/* the DSN goes back to the forwarder (the top mf=) */
	assert(dsn_send != NULL && strcmp(dsn_send, "<bounce@fwd.example>") == 0);

	/* forwarder propagates the DSN upstream (d=fwd.example aligns rt1) */
	memset(&sp, 0, sizeof sp);
	sp.sp_domain = "fwd.example";
	sp.sp_selector = "s2";
	sp.sp_key = k2;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";
	assert(dkim2_dsn_propagate(dsn, dsnlen, &sp, &prop, &proplen,
	                           &upstream) == 0);

	/* re-addressed to the originator's mf= */
	assert(upstream != NULL && strcmp(upstream, "<alice@example.com>") == 0);

	/* one MI / one sig, and the propagated DSN's own chain verifies */
	count_chain(prop, proplen, &nmi, &nsig);
	assert(nmi == 1 && nsig == 1);
	assert(verify_raw(prop, proplen) == DKIM2_V_PASS);

	/* and it authenticates: the embedded original is reverted to the
	** originator-only chain, which verifies, and fwd.example aligns with the
	** rebuilt rt= domain (fwd.example) */
	{
		dkim2_verify_opts_t vo;
		dkim2_verify_result_t ar;

		memset(&vo, 0, sizeof vo);
		vo.vo_dns_txt = zone_lookup;
		memset(&ar, 0, sizeof ar);
		assert(dkim2_dsn_authenticate(prop, proplen, &vo, &ar) == 0);
		assert(ar.vr_state == DKIM2_V_PASS);
		dkim2_verify_result_clear(&ar);
	}

	free(mi1);
	free(sig1);
	free(mi2);
	free(sig2);
	free(fwded);
	free(dsn);
	free(dsn_send);
	free(prop);
	free(upstream);
	EVP_PKEY_free(k1);
	EVP_PKEY_free(k2);
	EVP_PKEY_free(kd);
	zone_reset();
}

static void
test_not_a_dsn(void)
{
	const char *raw =
	    "From: a@b.example\r\n"
	    "To: c@d.example\r\n"
	    "Subject: plain\r\n"
	    "\r\n"
	    "not a DSN\r\n";
	size_t len = strlen(raw);
	dkim2_verify_opts_t vo;
	dkim2_verify_result_t ar;
	dkim2_sign_params_t sp;
	char *out = NULL;
	size_t outlen = 0;

	memset(&vo, 0, sizeof vo);
	memset(&ar, 0, sizeof ar);
	assert(dkim2_dsn_authenticate(raw, len, &vo, &ar) == 0);
	assert(ar.vr_state == DKIM2_V_PERMERROR);
	dkim2_verify_result_clear(&ar);

	memset(&sp, 0, sizeof sp);
	sp.sp_domain = "d.example";
	sp.sp_selector = "s";
	sp.sp_mf = "<>";
	assert(dkim2_dsn_propagate(raw, len, &sp, &out, &outlen, NULL) == -1);
	assert(out == NULL);
}

int
main(void)
{
	test_align();
	test_generate(DKIM2_ALG_RSA_SHA256, 2048);
	test_generate(DKIM2_ALG_ED25519_SHA256, 0);
	test_generate_misalign(DKIM2_ALG_RSA_SHA256, 2048);
	test_propagate(DKIM2_ALG_RSA_SHA256, 2048);
	test_propagate(DKIM2_ALG_ED25519_SHA256, 0);
	test_not_a_dsn();
	printf("t-dkim2-dsn: PASS\n");
	return 0;
}
