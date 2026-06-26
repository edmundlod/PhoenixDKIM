/*
**  phoenixdkim2-dsn.c -- standalone DKIM2 DSN tool for the testing phase.
**
**  Three subcommands mirror the Section 12 roles (see dkim2-dsn.h):
**
**    generate     -- build and sign a fresh DSN for the message on stdin,
**                    addressed back to the sender (end-MTA bounce).
**    propagate    -- propagate a received DSN (on stdin) upstream: undo this
**                    forwarder's modification, re-address to the now-top mf=,
**                    and re-sign as a new message (Section 12.1.1).
**    authenticate -- verify an inbound DSN (on stdin): the embedded original's
**                    chain plus d=/rt= alignment (Section 12.1.2).
**
**  This exercises the DKIM2 DSN library against fixtures without an MTA; it is
**  NOT the production bounce path.  How an MTA invokes a tool like this on its
**  bounce path (a Postfix pipe(8) transport, a per-domain catchall alias) is an
**  integration question still open upstream -- see docs/dkim2-dev-guide.md.
**
**  Usage:
**    phoenixdkim2-dsn generate  --key F --domain D --selector S [--alg A]
**        [--reason R] [--status 5.7.1] [--action failed] [--reporting-mta M]
**        [--to ADDR] [--final-recipient ADDR] < inbound.eml > dsn.eml
**    phoenixdkim2-dsn propagate --key F --domain D --selector S [--alg A]
**        < received-dsn.eml > propagated-dsn.eml
**    phoenixdkim2-dsn authenticate [--dns-fixture FILE] [--mail-from "<a@b>"]
**        [--ignore-timestamps] < dsn.eml
**
**  The DSN signer always uses MAIL FROM <> (a bounce must not itself bounce).
*/

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dkim2-crypto.h"
#include "dkim2-dns.h"
#include "dkim2-dsn.h"
#include "dkim2-sign.h"
#include "dkim2-verify.h"

static char *
read_all(FILE *f, size_t *len)
{
	size_t cap = 65536, n = 0;
	char *buf = malloc(cap);
	size_t r;

	if (buf == NULL)
		return NULL;
	while ((r = fread(buf + n, 1, cap - n, f)) > 0)
	{
		n += r;
		if (n == cap)
		{
			char *grown = realloc(buf, cap *= 2);

			if (grown == NULL)
			{
				free(buf);
				return NULL;
			}
			buf = grown;
		}
	}
	*len = n;
	return buf;
}

static EVP_PKEY *
load_key(const char *keyfile, dkim2_alg_t *alg, const char *algname)
{
	FILE *kf = fopen(keyfile, "rb");
	char *keypem;
	size_t keylen;
	EVP_PKEY *key;

	if (kf == NULL)
	{
		fprintf(stderr, "phoenixdkim2-dsn: cannot open key '%s'\n", keyfile);
		return NULL;
	}
	keypem = read_all(kf, &keylen);
	fclose(kf);
	key = keypem != NULL ? dkim2_privkey_load_pem(keypem, keylen) : NULL;
	free(keypem);
	if (key == NULL)
	{
		fprintf(stderr, "phoenixdkim2-dsn: bad private key\n");
		return NULL;
	}
	*alg = algname != NULL ? dkim2_alg_from_name(algname) : dkim2_pkey_alg(key);
	if (*alg == DKIM2_ALG_UNKNOWN)
	{
		fprintf(stderr, "phoenixdkim2-dsn: unknown/unsupported algorithm\n");
		EVP_PKEY_free(key);
		return NULL;
	}
	return key;
}

/* ── DNS fixture for authenticate (mirrors phoenixdkim2-verify) ───────────── */

static char **g_fix_q;
static char **g_fix_rec;
static size_t g_fix_n;

static char *
fixture_lookup(void *ctx, const char *qname, dkim2_dns_status_t *status)
{
	size_t i;

	(void) ctx;
	for (i = 0; i < g_fix_n; i++)
		if (strcmp(g_fix_q[i], qname) == 0)
		{
			*status = DKIM2_DNS_OK;
			return strdup(g_fix_rec[i]);
		}
	*status = DKIM2_DNS_NOKEY;
	return NULL;
}

static int
load_fixture(const char *path)
{
	FILE *f = fopen(path, "rb");
	char line[8192];

	if (f == NULL)
	{
		fprintf(stderr, "phoenixdkim2-dsn: cannot open fixture '%s'\n", path);
		return -1;
	}
	while (fgets(line, sizeof line, f) != NULL)
	{
		char *ws, *rec, *nl;

		if (line[0] == '#' || line[0] == '\n')
			continue;
		nl = strpbrk(line, "\r\n");
		if (nl != NULL)
			*nl = '\0';
		ws = strpbrk(line, " \t");
		if (ws == NULL)
			continue;
		*ws = '\0';
		rec = ws + 1;
		while (*rec == ' ' || *rec == '\t')
			rec++;
		g_fix_q = realloc(g_fix_q, (g_fix_n + 1) * sizeof *g_fix_q);
		g_fix_rec = realloc(g_fix_rec, (g_fix_n + 1) * sizeof *g_fix_rec);
		if (g_fix_q == NULL || g_fix_rec == NULL)
		{
			fclose(f);
			return -1;
		}
		g_fix_q[g_fix_n] = strdup(line);
		g_fix_rec[g_fix_n] = strdup(rec);
		g_fix_n++;
	}
	fclose(f);
	return 0;
}

/* ── subcommands ──────────────────────────────────────────────────────────── */

static int
cmd_generate(int argc, char **argv)
{
	const char *keyfile = NULL, *domain = NULL, *selector = NULL;
	const char *algname = NULL;
	dkim2_dsn_params_t dp;
	dkim2_sign_params_t sp;
	dkim2_alg_t alg;
	EVP_PKEY *key;
	char *msg, *out = NULL, *send_to = NULL;
	size_t msglen, outlen = 0;
	int i, ret = 2;

	memset(&dp, 0, sizeof dp);
	for (i = 0; i < argc; i++)
	{
		if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
			keyfile = argv[++i];
		else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
			domain = argv[++i];
		else if (strcmp(argv[i], "--selector") == 0 && i + 1 < argc)
			selector = argv[++i];
		else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc)
			algname = argv[++i];
		else if (strcmp(argv[i], "--reason") == 0 && i + 1 < argc)
			dp.dp_reason = argv[++i];
		else if (strcmp(argv[i], "--status") == 0 && i + 1 < argc)
			dp.dp_status = argv[++i];
		else if (strcmp(argv[i], "--action") == 0 && i + 1 < argc)
			dp.dp_action = argv[++i];
		else if (strcmp(argv[i], "--reporting-mta") == 0 && i + 1 < argc)
			dp.dp_reporting_mta = argv[++i];
		else if (strcmp(argv[i], "--to") == 0 && i + 1 < argc)
			dp.dp_to = argv[++i];
		else if (strcmp(argv[i], "--final-recipient") == 0 && i + 1 < argc)
			dp.dp_final_recipient = argv[++i];
		else
		{
			fprintf(stderr, "phoenixdkim2-dsn generate: unknown option '%s'\n",
			        argv[i]);
			return 2;
		}
	}
	if (keyfile == NULL || domain == NULL || selector == NULL)
	{
		fprintf(stderr, "usage: phoenixdkim2-dsn generate --key F --domain D "
		        "--selector S [--alg A] [--reason R] [--status S] [--action A] "
		        "[--reporting-mta M] [--to ADDR] [--final-recipient ADDR] "
		        "< inbound.eml\n");
		return 2;
	}
	key = load_key(keyfile, &alg, algname);
	if (key == NULL)
		return 2;

	msg = read_all(stdin, &msglen);
	if (msg == NULL)
	{
		EVP_PKEY_free(key);
		return 2;
	}

	memset(&sp, 0, sizeof sp);
	sp.sp_domain = domain;
	sp.sp_selector = selector;
	sp.sp_key = key;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";	/* a DSN must not itself bounce */

	if (dkim2_dsn_generate(msg, msglen, &dp, &sp, &out, &outlen,
	                       &send_to) != 0)
	{
		fprintf(stderr, "phoenixdkim2-dsn generate: failed (alignment, "
		        "missing destination, or signing error)\n");
		ret = 1;
		goto done;
	}
	fwrite(out, 1, outlen, stdout);
	fprintf(stderr, "phoenixdkim2-dsn: send to %s\n",
	        send_to != NULL ? send_to : "(unknown)");
	ret = 0;

  done:
	free(out);
	free(send_to);
	free(msg);
	EVP_PKEY_free(key);
	return ret;
}

static int
cmd_propagate(int argc, char **argv)
{
	const char *keyfile = NULL, *domain = NULL, *selector = NULL;
	const char *algname = NULL;
	dkim2_sign_params_t sp;
	dkim2_alg_t alg;
	EVP_PKEY *key;
	char *msg, *out = NULL, *upstream = NULL;
	size_t msglen, outlen = 0;
	int i, ret = 2;

	for (i = 0; i < argc; i++)
	{
		if (strcmp(argv[i], "--key") == 0 && i + 1 < argc)
			keyfile = argv[++i];
		else if (strcmp(argv[i], "--domain") == 0 && i + 1 < argc)
			domain = argv[++i];
		else if (strcmp(argv[i], "--selector") == 0 && i + 1 < argc)
			selector = argv[++i];
		else if (strcmp(argv[i], "--alg") == 0 && i + 1 < argc)
			algname = argv[++i];
		else
		{
			fprintf(stderr, "phoenixdkim2-dsn propagate: unknown option '%s'\n",
			        argv[i]);
			return 2;
		}
	}
	if (keyfile == NULL || domain == NULL || selector == NULL)
	{
		fprintf(stderr, "usage: phoenixdkim2-dsn propagate --key F --domain D "
		        "--selector S [--alg A] < received-dsn.eml\n");
		return 2;
	}
	key = load_key(keyfile, &alg, algname);
	if (key == NULL)
		return 2;

	msg = read_all(stdin, &msglen);
	if (msg == NULL)
	{
		EVP_PKEY_free(key);
		return 2;
	}

	memset(&sp, 0, sizeof sp);
	sp.sp_domain = domain;
	sp.sp_selector = selector;
	sp.sp_key = key;
	sp.sp_alg = alg;
	sp.sp_mf = "<>";

	if (dkim2_dsn_propagate(msg, msglen, &sp, &out, &outlen, &upstream) != 0)
	{
		fprintf(stderr, "phoenixdkim2-dsn propagate: failed (not a DSN, no "
		        "embedded original, no upstream, alignment, or signing error)\n");
		ret = 1;
		goto done;
	}
	fwrite(out, 1, outlen, stdout);
	fprintf(stderr, "phoenixdkim2-dsn: propagate upstream to %s\n",
	        upstream != NULL ? upstream : "(unknown)");
	ret = 0;

  done:
	free(out);
	free(upstream);
	free(msg);
	EVP_PKEY_free(key);
	return ret;
}

static int
cmd_authenticate(int argc, char **argv)
{
	const char *fixture = NULL, *mailfrom = NULL;
	dkim2_verify_opts_t opts;
	dkim2_verify_result_t res;
	char *msg;
	size_t msglen;
	int i, ret = 2;

	memset(&opts, 0, sizeof opts);
	for (i = 0; i < argc; i++)
	{
		if (strcmp(argv[i], "--dns-fixture") == 0 && i + 1 < argc)
			fixture = argv[++i];
		else if (strcmp(argv[i], "--mail-from") == 0 && i + 1 < argc)
			mailfrom = argv[++i];
		else if (strcmp(argv[i], "--ignore-timestamps") == 0)
			opts.vo_ignore_timestamps = 1;
		else
		{
			fprintf(stderr, "phoenixdkim2-dsn authenticate: unknown option "
			        "'%s'\n", argv[i]);
			return 2;
		}
	}
	if (fixture != NULL && load_fixture(fixture) != 0)
		return 2;
	if (fixture != NULL)
	{
		opts.vo_dns_txt = fixture_lookup;
		opts.vo_dns_ctx = NULL;
	}
	opts.vo_mail_from = mailfrom;

	msg = read_all(stdin, &msglen);
	if (msg == NULL)
		return 2;

	if (dkim2_dsn_authenticate(msg, msglen, &opts, &res) != 0)
	{
		fprintf(stderr, "phoenixdkim2-dsn authenticate: internal error\n");
		free(msg);
		return 2;
	}
	switch (res.vr_state)
	{
	case DKIM2_V_PASS:		ret = 0; break;
	case DKIM2_V_FAIL:		ret = 1; break;
	case DKIM2_V_PERMERROR:		ret = 2; break;
	case DKIM2_V_TEMPERROR:		ret = 3; break;
	case DKIM2_V_NONE:		ret = 4; break;
	}
	printf("%s%s%s\n",
	    res.vr_state == DKIM2_V_PASS ? "pass" :
	    res.vr_state == DKIM2_V_FAIL ? "fail" :
	    res.vr_state == DKIM2_V_PERMERROR ? "permerror" :
	    res.vr_state == DKIM2_V_TEMPERROR ? "temperror" : "none",
	    res.vr_message != NULL ? ": " : "",
	    res.vr_message != NULL ? res.vr_message : "");
	dkim2_verify_result_clear(&res);
	free(msg);
	return ret;
}

int
main(int argc, char **argv)
{
	if (argc < 2)
	{
		fprintf(stderr, "usage: phoenixdkim2-dsn "
		        "{generate|propagate|authenticate} [options] < message\n");
		return 2;
	}
	if (strcmp(argv[1], "generate") == 0)
		return cmd_generate(argc - 2, argv + 2);
	if (strcmp(argv[1], "propagate") == 0)
		return cmd_propagate(argc - 2, argv + 2);
	if (strcmp(argv[1], "authenticate") == 0)
		return cmd_authenticate(argc - 2, argv + 2);
	fprintf(stderr, "phoenixdkim2-dsn: unknown subcommand '%s'\n", argv[1]);
	return 2;
}
