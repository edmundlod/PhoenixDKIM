/*
**  Copyright (c) 2026, The PhoenixDKIM Authors.  All rights reserved.
**
**  dkim2-dsn.c -- DKIM2 Delivery Status Notifications (Section 12).  See
**  dkim2-dsn.h for the role taxonomy and the alignment rationale.
**
**  The module is self-contained: it reuses dkim2-eml (message splitting),
**  dkim2-recipe (one-hop undo), dkim2-sign (sign-as-new), dkim2-verify (embedded
**  authentication) and dkim2-header (signature/MI parsing).  The only genuinely
**  new plumbing is a minimal multipart/report builder and splitter -- just
**  enough to assemble a DSN and to re-open one for propagation, not a general
**  MIME engine.
*/

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/types.h>
#include <time.h>

#include "base64.h"
#include "dkim2-dsn.h"
#include "dkim2-eml.h"
#include "dkim2-header.h"
#include "dkim2-recipe.h"
#include "dkim2-sign.h"
#include "dkim2-verify.h"

/* ── growable byte buffer ─────────────────────────────────────────────────── */

struct sb
{
	char	*p;
	size_t	 len;
	size_t	 cap;
	int	 err;	/* sticky: set on OOM, checked once at the end */
};

static void
sb_add(struct sb *b, const char *s, size_t n)
{
	if (b->err)
		return;
	if (b->len + n + 1 > b->cap)
	{
		size_t nc = b->cap != 0 ? b->cap : 256;
		char *np;

		while (nc < b->len + n + 1)
			nc *= 2;
		np = realloc(b->p, nc);
		if (np == NULL)
		{
			b->err = 1;
			return;
		}
		b->p = np;
		b->cap = nc;
	}
	memcpy(b->p + b->len, s, n);
	b->len += n;
	b->p[b->len] = '\0';
}

static void
sb_str(struct sb *b, const char *s)
{
	sb_add(b, s, strlen(s));
}

/* ── small string / header helpers ────────────────────────────────────────── */

/* Field name (before ':') equals name, case-insensitively. */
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

/* Pointer to a field's value (just past ':' and leading WSP); NULL if no colon. */
static const char *
field_value(const char *field)
{
	const char *colon = strchr(field, ':');

	if (colon == NULL)
		return NULL;
	colon++;
	while (*colon == ' ' || *colon == '\t')
		colon++;
	return colon;
}

/* Case-insensitive substring search. */
static const char *
ci_strstr(const char *hay, const char *needle)
{
	size_t ln = strlen(needle);

	if (ln == 0)
		return hay;
	for (; *hay != '\0'; hay++)
		if (strncasecmp(hay, needle, ln) == 0)
			return hay;
	return NULL;
}

/* base64-decode a NUL-terminated tag value into a fresh string (NULL on error). */
static char *
b64_decode_str(const char *b64)
{
	size_t n = strlen(b64);
	u_char *out = malloc(n + 1);
	int d;

	if (out == NULL)
		return NULL;
	d = dkim_base64_decode((const u_char *) b64, out, n + 1);
	if (d < 0)
	{
		free(out);
		return NULL;
	}
	out[d] = '\0';
	return (char *) out;
}

/* Extract the domain from an addr-spec / angle-addr ("<a@b.com>" -> "b.com").
** Returns a malloc'd string, or NULL when there is no domain ("<>"). */
static char *
addr_domain(const char *addr)
{
	const char *at = strrchr(addr, '@');
	size_t n = 0;
	char *r;

	if (at == NULL)
		return NULL;
	at++;
	while (at[n] != '\0' && at[n] != '>' && at[n] != ' ' && at[n] != '\t' &&
	       at[n] != ';')
		n++;
	if (n == 0)
		return NULL;
	r = malloc(n + 1);
	if (r == NULL)
		return NULL;
	memcpy(r, at, n);
	r[n] = '\0';
	return r;
}

/* Highest-i= DKIM2-Signature among the header fields (caller frees), or NULL. */
static dkim2_signature_t *
top_sig(char *const *headers, size_t nh)
{
	dkim2_signature_t *best = NULL;
	size_t i;

	for (i = 0; i < nh; i++)
	{
		dkim2_signature_t *s;

		if (!field_is(headers[i], "dkim2-signature"))
			continue;
		s = dkim2_signature_parse(field_value(headers[i]),
		    strlen(field_value(headers[i])));
		if (s == NULL)
			continue;
		if (best == NULL || s->sig_i > best->sig_i)
		{
			dkim2_signature_free(best);
			best = s;
		}
		else
			dkim2_signature_free(s);
	}
	return best;
}

/* ── sign-as-new ──────────────────────────────────────────────────────────── */

/*
**  Sign a chain-free message so it carries exactly one Message-Instance (m=1)
**  and one DKIM2-Signature (i=1).  The emitted bytes are rebuilt from the parsed
**  message so they are byte-identical to what was hashed.
*/
static int
sign_as_new(const dkim2_sign_params_t *sp, const char *raw, size_t rawlen,
            char **out, size_t *outlen)
{
	dkim2_eml_t *eml = dkim2_eml_parse(raw, rawlen);
	char *mi = NULL, *sig = NULL;
	struct sb b = { 0 };
	size_t i;
	int rc = -1;

	if (eml == NULL)
		return -1;
	if (dkim2_sign(sp, (const char *const *) eml->em_headers,
	               eml->em_nheaders, eml->em_body, eml->em_bodylen,
	               &mi, &sig) != 0)
		goto done;
	if (mi != NULL)
	{
		sb_str(&b, mi);
		sb_str(&b, "\r\n");
	}
	sb_str(&b, sig);
	sb_str(&b, "\r\n");
	for (i = 0; i < eml->em_nheaders; i++)
	{
		sb_str(&b, eml->em_headers[i]);
		sb_str(&b, "\r\n");
	}
	sb_str(&b, "\r\n");
	sb_add(&b, eml->em_body, eml->em_bodylen);
	if (b.err)
		goto done;
	*out = b.p;
	*outlen = b.len;
	b.p = NULL;
	rc = 0;

  done:
	free(mi);
	free(sig);
	free(b.p);
	dkim2_eml_free(eml);
	return rc;
}

/* Rebuild a parsed message into canonical CRLF raw bytes (headers, blank, body). */
static char *
eml_to_raw(const dkim2_eml_t *eml, size_t *lenout)
{
	struct sb b = { 0 };
	size_t i;

	for (i = 0; i < eml->em_nheaders; i++)
	{
		sb_str(&b, eml->em_headers[i]);
		sb_str(&b, "\r\n");
	}
	sb_str(&b, "\r\n");
	sb_add(&b, eml->em_body, eml->em_bodylen);
	if (b.err)
	{
		free(b.p);
		return NULL;
	}
	if (lenout != NULL)
		*lenout = b.len;
	return b.p;
}

/* ── alignment predicate ──────────────────────────────────────────────────── */

int
dkim2_dsn_align(const char *d, const char *rt_domain)
{
	size_t ld, lr;

	if (d == NULL || rt_domain == NULL)
		return 0;
	ld = strlen(d);
	lr = strlen(rt_domain);
	if (ld == lr)
		return strcasecmp(d, rt_domain) == 0;
	if (ld > lr)
		return d[ld - lr - 1] == '.' &&
		       strcasecmp(d + ld - lr, rt_domain) == 0;
	return 0;
}

/* ── generate ─────────────────────────────────────────────────────────────── */

static void
gen_boundary(char *buf, size_t n)
{
	static unsigned long ctr;

	snprintf(buf, n, "=_phoenixdkim2dsn_%lx_%lx",
	    (unsigned long) time(NULL), ctr++);
}

int
dkim2_dsn_generate(const char *raw, size_t rawlen,
                   const dkim2_dsn_params_t *dp, const dkim2_sign_params_t *sp,
                   char **out, size_t *outlen, char **send_to)
{
	dkim2_dsn_params_t d = { 0 };
	dkim2_eml_t *orig = NULL;
	dkim2_signature_t *top = NULL;
	char *to = NULL, *final = NULL, *embed = NULL;
	size_t embedlen = 0;
	char boundary[64];
	struct sb b = { 0 };
	size_t i;
	int rc = -1;

	if (dp != NULL)
		d = *dp;
	if (d.dp_reporting_mta == NULL)
		d.dp_reporting_mta = sp->sp_domain;
	if (d.dp_status == NULL)
		d.dp_status = "5.7.1";
	if (d.dp_action == NULL)
		d.dp_action = "failed";
	if (d.dp_reason == NULL)
		d.dp_reason = "message could not be delivered";

	orig = dkim2_eml_parse(raw, rawlen);
	if (orig == NULL)
		return -1;
	top = top_sig(orig->em_headers, orig->em_nheaders);

	/* Bounce destination: explicit override, else the top signature's mf=,
	** else the original From: header. */
	if (d.dp_to != NULL && *d.dp_to != '\0' && strcmp(d.dp_to, "<>") != 0)
		to = strdup(d.dp_to);
	if (to == NULL && top != NULL && top->sig_mf != NULL)
	{
		to = b64_decode_str(top->sig_mf);
		if (to != NULL && strcmp(to, "<>") == 0)
		{
			free(to);
			to = NULL;
		}
	}
	if (to == NULL)
	{
		for (i = 0; i < orig->em_nheaders; i++)
			if (field_is(orig->em_headers[i], "from"))
			{
				to = strdup(field_value(orig->em_headers[i]));
				break;
			}
	}
	if (to == NULL)
		goto done;

	/* Alignment: when the inbound message is DKIM2-signed, the DSN's d= must
	** be same-or-subdomain of the top signature's rt= (recipient) domain.  An
	** unsigned inbound has no rt= to bind to, so the check is skipped. */
	if (top != NULL && top->sig_rt_count > 0)
	{
		char *rt = b64_decode_str(top->sig_rt[0]);
		char *rtdom = rt != NULL ? addr_domain(rt) : NULL;
		int aligned = rtdom != NULL ?
		    dkim2_dsn_align(sp->sp_domain, rtdom) : 1;

		free(rt);
		free(rtdom);
		if (!aligned)
			goto done;
	}

	/* Final-Recipient: explicit, else the original To:, else the bounce dest. */
	if (d.dp_final_recipient != NULL)
		final = strdup(d.dp_final_recipient);
	else
	{
		for (i = 0; i < orig->em_nheaders && final == NULL; i++)
			if (field_is(orig->em_headers[i], "to"))
				final = strdup(field_value(orig->em_headers[i]));
		if (final == NULL)
			final = strdup(to);
	}
	if (final == NULL)
		goto done;

	embed = eml_to_raw(orig, &embedlen);
	if (embed == NULL)
		goto done;

	gen_boundary(boundary, sizeof boundary);

	/* Top-level DSN headers. */
	sb_str(&b, "From: Mail Delivery System <postmaster@");
	sb_str(&b, sp->sp_domain);
	sb_str(&b, ">\r\nTo: ");
	sb_str(&b, to);
	sb_str(&b, "\r\nSubject: Delivery Status Notification (Failure)\r\n");
	sb_str(&b, "MIME-Version: 1.0\r\n");
	sb_str(&b, "Content-Type: multipart/report; "
	    "report-type=delivery-status;\r\n\tboundary=\"");
	sb_str(&b, boundary);
	sb_str(&b, "\"\r\n\r\n");

	/* Part 1 -- human-readable. */
	sb_str(&b, "--");
	sb_str(&b, boundary);
	sb_str(&b, "\r\nContent-Type: text/plain; charset=UTF-8\r\n"
	    "Content-Transfer-Encoding: 7bit\r\n\r\n");
	sb_str(&b, "This is a DKIM2 Delivery Status Notification.\r\n\r\n"
	    "Your message could not be delivered to one or more recipients.\r\n\r\n"
	    "Reason: ");
	sb_str(&b, d.dp_reason);
	sb_str(&b, "\r\n");

	/* Part 2 -- machine-readable delivery status. */
	sb_str(&b, "--");
	sb_str(&b, boundary);
	sb_str(&b, "\r\nContent-Type: message/delivery-status\r\n\r\n");
	sb_str(&b, "Reporting-MTA: dns; ");
	sb_str(&b, d.dp_reporting_mta);
	sb_str(&b, "\r\n\r\nFinal-Recipient: rfc822; ");
	sb_str(&b, final);
	sb_str(&b, "\r\nAction: ");
	sb_str(&b, d.dp_action);
	sb_str(&b, "\r\nStatus: ");
	sb_str(&b, d.dp_status);
	sb_str(&b, "\r\nDiagnostic-Code: smtp; ");
	sb_str(&b, d.dp_status);
	sb_str(&b, " ");
	sb_str(&b, d.dp_reason);
	sb_str(&b, "\r\n");

	/* Part 3 -- the original message. */
	sb_str(&b, "--");
	sb_str(&b, boundary);
	sb_str(&b, "\r\nContent-Type: message/rfc822\r\n\r\n");
	sb_add(&b, embed, embedlen);
	sb_str(&b, "\r\n--");
	sb_str(&b, boundary);
	sb_str(&b, "--\r\n");

	if (b.err)
		goto done;

	/* The DSN's own signature binds its envelope: MAIL FROM <> (from the
	** caller) and RCPT TO the bounce destination. */
	{
		dkim2_sign_params_t sp2 = *sp;
		const char *rtv[1] = { to };

		sp2.sp_rt = rtv;
		sp2.sp_rt_count = 1;
		if (sign_as_new(&sp2, b.p, b.len, out, outlen) != 0)
			goto done;
	}

	if (send_to != NULL)
	{
		*send_to = to;
		to = NULL;
	}
	rc = 0;

  done:
	free(b.p);
	free(to);
	free(final);
	free(embed);
	dkim2_signature_free(top);
	dkim2_eml_free(orig);
	return rc;
}

/* ── multipart split (propagate) ──────────────────────────────────────────── */

/* Extract the boundary= parameter from a Content-Type value (malloc'd). */
static char *
ct_boundary(const char *ct)
{
	const char *p = ci_strstr(ct, "boundary");
	size_t n = 0;
	char *out;

	if (p == NULL)
		return NULL;
	p += strlen("boundary");
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p != '=')
		return NULL;
	p++;
	while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
		p++;
	if (*p == '"')
	{
		const char *q;

		p++;
		q = strchr(p, '"');
		if (q == NULL)
			return NULL;
		n = (size_t) (q - p);
	}
	else
		while (p[n] != '\0' && p[n] != ';' && p[n] != ' ' && p[n] != '\t' &&
		       p[n] != '\r' && p[n] != '\n')
			n++;
	out = malloc(n + 1);
	if (out == NULL)
		return NULL;
	memcpy(out, p, n);
	out[n] = '\0';
	return out;
}

/* Whether a delimiter token sits at offset i and begins a line. */
static int
delim_at(const char *body, size_t blen, size_t i, const char *delim, size_t dl)
{
	if (i + dl > blen)
		return 0;
	if (i != 0 && body[i - 1] != '\n')
		return 0;
	return memcmp(body + i, delim, dl) == 0;
}

/*
**  Split a multipart body into its parts.  Each returned entry is one part's
**  full block (its headers, the blank line, and its body), with the CRLF that
**  precedes the next delimiter removed.  Returns 0 only if the closing
**  delimiter ("--boundary--") was seen.
*/
static int
split_parts(const char *body, size_t blen, const char *boundary,
            char ***parts_out, size_t *nparts_out)
{
	size_t bl = strlen(boundary);
	char *delim = malloc(bl + 3);
	size_t dl = bl + 2;
	char **parts = NULL;
	size_t np = 0, cap = 0;
	size_t i = 0;
	int closed = 0;

	if (delim == NULL)
		return -1;
	memcpy(delim, "--", 2);
	memcpy(delim + 2, boundary, bl);
	delim[dl] = '\0';

	while (i + dl <= blen)
	{
		size_t after, cs, j, ce;
		char *p;

		if (!delim_at(body, blen, i, delim, dl))
		{
			i++;
			continue;
		}
		after = i + dl;
		if (after + 1 < blen && body[after] == '-' && body[after + 1] == '-')
		{
			closed = 1;
			break;
		}
		/* skip to the start of the line after the delimiter */
		cs = after;
		while (cs < blen && body[cs] != '\n')
			cs++;
		if (cs < blen)
			cs++;
		/* find the next delimiter */
		j = cs;
		while (j + dl <= blen && !delim_at(body, blen, j, delim, dl))
			j++;
		if (j + dl > blen)
			break;
		ce = j;
		if (ce >= 2 && body[ce - 2] == '\r' && body[ce - 1] == '\n')
			ce -= 2;
		else if (ce >= 1 && body[ce - 1] == '\n')
			ce -= 1;
		p = malloc(ce - cs + 1);
		if (p == NULL)
			break;
		memcpy(p, body + cs, ce - cs);
		p[ce - cs] = '\0';
		if (np == cap)
		{
			size_t nc = cap != 0 ? cap * 2 : 4;
			char **grown = realloc(parts, nc * sizeof *parts);

			if (grown == NULL)
			{
				free(p);
				break;
			}
			parts = grown;
			cap = nc;
		}
		parts[np++] = p;
		i = j;
	}
	free(delim);
	*parts_out = parts;
	*nparts_out = np;
	return closed ? 0 : -1;
}

/* Split a part block into its header text and a pointer to its body. */
static const char *
part_body(const char *part)
{
	const char *sep = strstr(part, "\r\n\r\n");

	if (sep != NULL)
		return sep + 4;
	sep = strstr(part, "\n\n");
	return sep != NULL ? sep + 2 : NULL;
}

/* ── one-hop undo of an embedded original ─────────────────────────────────── */

struct undone
{
	char	*full;		/* message/rfc822 raw (NULL when !body_ok) */
	char	*hdrs;		/* text/rfc822-headers raw (always set) */
	char	*upstream;	/* decoded mf= of the now-top signature */
	char	*rt_dom;	/* now-top rt= domain, for alignment (may be NULL) */
	int	 body_ok;	/* 1 = body recovered; 0 = headers-only */
};

static void
undone_clear(struct undone *u)
{
	free(u->full);
	free(u->hdrs);
	free(u->upstream);
	free(u->rt_dom);
	memset(u, 0, sizeof *u);
}

/*
**  Reconstruct the embedded original to the state the forwarder relayed it:
**  undo the forwarder's own Message-Instance modification (if it added one) and
**  strip the DKIM2-Signature it added.  "Its own" instance is the highest one
**  *and* one this forwarder introduced -- detected as the top signature being
**  the lowest-i= signature that references that instance.  A plain re-signer
**  (signature only, no new instance) leaves the upstream instances untouched.
*/
static int
undo_top_hop(const char *raw, size_t rawlen, struct undone *u)
{
	dkim2_eml_t *eml = dkim2_eml_parse(raw, rawlen);
	char **content = NULL;
	size_t ncontent = 0;
	char *body = NULL;
	size_t bodylen = 0;
	uint64_t high_m = 0, top_i = 0, min_i_for_high = 0;
	char *high_mi_r = NULL;	/* owned copy of the highest MI's r= value */
	dkim2_signature_t *newtop = NULL;
	int we_added_mi = 0, reverted = 0, body_ok = 1, has_mi = 0;
	int nsig = 0;
	struct sb full = { 0 }, hdrs = { 0 };
	size_t i;
	int rc = -1;

	memset(u, 0, sizeof *u);
	if (eml == NULL)
		return -1;

	/* Survey the chain: highest m=, top i=, the lowest i= that references the
	** highest instance, and snapshot the content (non-chain) headers. */
	content = calloc(eml->em_nheaders != 0 ? eml->em_nheaders : 1,
	    sizeof *content);
	if (content == NULL)
		goto done;
	for (i = 0; i < eml->em_nheaders; i++)
	{
		const char *f = eml->em_headers[i];

		if (field_is(f, "message-instance"))
		{
			dkim2_mi_t *m = dkim2_mi_parse(field_value(f),
			    strlen(field_value(f)));

			has_mi = 1;
			if (m != NULL && m->mi_m >= high_m)
				high_m = m->mi_m;	/* recipe captured in the next pass */
			dkim2_mi_free(m);
			continue;
		}
		if (field_is(f, "dkim2-signature"))
		{
			dkim2_signature_t *s = dkim2_signature_parse(field_value(f),
			    strlen(field_value(f)));

			if (s != NULL)
			{
				nsig++;
				if (s->sig_i > top_i)
					top_i = s->sig_i;
			}
			dkim2_signature_free(s);
			continue;
		}
		content[ncontent] = strdup(f);
		if (content[ncontent] == NULL)
			goto done;
		ncontent++;
	}
	if (nsig == 0)
		goto done;	/* not a DKIM2 message -- no upstream to derive */

	/* Recipe of, and lowest-i referencing, the highest instance. */
	for (i = 0; i < eml->em_nheaders; i++)
	{
		const char *f = eml->em_headers[i];

		if (field_is(f, "message-instance"))
		{
			dkim2_mi_t *m = dkim2_mi_parse(field_value(f),
			    strlen(field_value(f)));

			if (m != NULL && m->mi_m == high_m && m->mi_r != NULL)
			{
				free(high_mi_r);
				high_mi_r = strdup(m->mi_r);
			}
			dkim2_mi_free(m);
		}
		else if (field_is(f, "dkim2-signature"))
		{
			dkim2_signature_t *s = dkim2_signature_parse(field_value(f),
			    strlen(field_value(f)));

			if (s != NULL && s->sig_m == high_m &&
			    (min_i_for_high == 0 || s->sig_i < min_i_for_high))
				min_i_for_high = s->sig_i;
			dkim2_signature_free(s);
		}
	}
	we_added_mi = has_mi && min_i_for_high == top_i && min_i_for_high != 0;

	/* Current body (the recipe, if any, reconstructs the previous body from it). */
	body = malloc(eml->em_bodylen != 0 ? eml->em_bodylen : 1);
	if (body == NULL)
		goto done;
	memcpy(body, eml->em_body, eml->em_bodylen);
	bodylen = eml->em_bodylen;

	/* If we added the highest instance, undo its recipe (reverting content and
	** body) before dropping that Message-Instance. */
	if (we_added_mi && high_mi_r != NULL)
	{
		dkim2_recipe_t *rec = dkim2_recipe_parse(high_mi_r,
		    strlen(high_mi_r));
		char **ph = NULL;
		size_t pnh = 0;
		char *pb = NULL;
		size_t pbl = 0;
		int ar;

		if (rec == NULL)
			goto done;
		ar = dkim2_recipe_apply(rec, (const char *const *) content,
		    ncontent, body, bodylen, &ph, &pnh, &pb, &pbl);
		dkim2_recipe_free(rec);
		if (ar == 0)
		{
			for (i = 0; i < ncontent; i++)
				free(content[i]);
			free(content);
			free(body);
			content = ph;
			ncontent = pnh;
			body = pb;
			bodylen = pbl;
			reverted = 1;
		}
		else if (ar == 1)
			body_ok = 0;	/* "b":null -- body unrecoverable */
		else
			goto done;
	}

	/* The now-top signature is the highest remaining one (i < top_i if we are
	** stripping our own top signature).  Derive the upstream MAIL FROM and the
	** rt= domain to align against from it. */
	for (i = 0; i < eml->em_nheaders; i++)
	{
		const char *f = eml->em_headers[i];
		dkim2_signature_t *s;

		if (!field_is(f, "dkim2-signature"))
			continue;
		s = dkim2_signature_parse(field_value(f), strlen(field_value(f)));
		if (s == NULL)
			continue;
		if (s->sig_i != top_i &&
		    (newtop == NULL || s->sig_i > newtop->sig_i))
		{
			dkim2_signature_free(newtop);
			newtop = s;
		}
		else
			dkim2_signature_free(s);
	}
	if (newtop == NULL || newtop->sig_mf == NULL)
		goto done;	/* nothing left to address the propagated DSN to */
	u->upstream = b64_decode_str(newtop->sig_mf);
	if (u->upstream == NULL)
		goto done;
	if (newtop->sig_rt_count > 0)
	{
		char *rt = b64_decode_str(newtop->sig_rt[0]);

		if (rt != NULL)
			u->rt_dom = addr_domain(rt);
		free(rt);
	}

	/* Emit the surviving chain: signatures (skip the stripped top), instances
	** (skip the removed highest one if we added it), then content. */
	for (i = 0; i < eml->em_nheaders; i++)
	{
		const char *f = eml->em_headers[i];
		dkim2_signature_t *s;

		if (!field_is(f, "dkim2-signature"))
			continue;
		s = dkim2_signature_parse(field_value(f), strlen(field_value(f)));
		if (s != NULL && s->sig_i != top_i)
		{
			sb_str(&full, f);
			sb_str(&full, "\r\n");
			sb_str(&hdrs, f);
			sb_str(&hdrs, "\r\n");
		}
		dkim2_signature_free(s);
	}
	for (i = 0; i < eml->em_nheaders; i++)
	{
		const char *f = eml->em_headers[i];
		dkim2_mi_t *m;

		if (!field_is(f, "message-instance"))
			continue;
		m = dkim2_mi_parse(field_value(f), strlen(field_value(f)));
		if (m != NULL && !(we_added_mi && m->mi_m == high_m))
		{
			sb_str(&full, f);
			sb_str(&full, "\r\n");
			sb_str(&hdrs, f);
			sb_str(&hdrs, "\r\n");
		}
		dkim2_mi_free(m);
	}
	if (reverted)
		for (i = 0; i < ncontent; i++)
		{
			sb_str(&full, content[i]);
			sb_str(&full, "\r\n");
			sb_str(&hdrs, content[i]);
			sb_str(&hdrs, "\r\n");
		}
	else
		for (i = 0; i < eml->em_nheaders; i++)
		{
			const char *f = eml->em_headers[i];

			if (field_is(f, "message-instance") ||
			    field_is(f, "dkim2-signature"))
				continue;
			sb_str(&full, f);
			sb_str(&full, "\r\n");
			sb_str(&hdrs, f);
			sb_str(&hdrs, "\r\n");
		}
	if (body_ok)
	{
		sb_str(&full, "\r\n");
		sb_add(&full, body, bodylen);
	}
	if (full.err || hdrs.err)
		goto done;

	u->body_ok = body_ok;
	u->hdrs = hdrs.p;
	hdrs.p = NULL;
	if (body_ok)
	{
		u->full = full.p;
		full.p = NULL;
	}
	rc = 0;

  done:
	free(high_mi_r);
	free(full.p);
	free(hdrs.p);
	dkim2_signature_free(newtop);
	for (i = 0; content != NULL && i < ncontent; i++)
		free(content[i]);
	free(content);
	free(body);
	dkim2_eml_free(eml);
	if (rc != 0)
		undone_clear(u);
	return rc;
}

/* ── propagate ────────────────────────────────────────────────────────────── */

int
dkim2_dsn_propagate(const char *raw, size_t rawlen,
                    const dkim2_sign_params_t *sp, char **out, size_t *outlen,
                    char **upstream_mailfrom)
{
	dkim2_eml_t *dsn = dkim2_eml_parse(raw, rawlen);
	char *boundary = NULL;
	char **parts = NULL;
	size_t nparts = 0, emb_idx = (size_t) -1;
	struct undone u = { 0 };
	struct sb body = { 0 }, msg = { 0 };
	const char *ct = NULL;
	size_t i;
	int rc = -1;

	if (dsn == NULL)
		return -1;
	for (i = 0; i < dsn->em_nheaders; i++)
		if (field_is(dsn->em_headers[i], "content-type"))
		{
			ct = field_value(dsn->em_headers[i]);
			break;
		}
	if (ct == NULL || ci_strstr(ct, "multipart/report") == NULL)
		goto done;
	boundary = ct_boundary(ct);
	if (boundary == NULL)
		goto done;
	if (split_parts(dsn->em_body, dsn->em_bodylen, boundary, &parts,
	                &nparts) != 0)
		goto done;

	/* Locate the embedded original part. */
	for (i = 0; i < nparts; i++)
	{
		if (ci_strstr(parts[i], "message/rfc822") != NULL ||
		    ci_strstr(parts[i], "text/rfc822-headers") != NULL)
		{
			emb_idx = i;
			break;
		}
	}
	if (emb_idx == (size_t) -1)
		goto done;

	{
		const char *eb = part_body(parts[emb_idx]);

		if (eb == NULL)
			goto done;
		if (undo_top_hop(eb, strlen(eb), &u) != 0)
			goto done;
	}

	/* Alignment: our d= must be same-or-subdomain of the rebuilt original's
	** now-top rt= domain. */
	if (u.rt_dom != NULL && !dkim2_dsn_align(sp->sp_domain, u.rt_dom))
		goto done;

	/* Reassemble the multipart body, swapping in the rebuilt embedded part. */
	for (i = 0; i < nparts; i++)
	{
		sb_str(&body, "--");
		sb_str(&body, boundary);
		sb_str(&body, "\r\n");
		if (i == emb_idx)
		{
			if (u.body_ok)
			{
				sb_str(&body, "Content-Type: message/rfc822\r\n\r\n");
				sb_str(&body, u.full);
			}
			else
			{
				sb_str(&body, "Content-Type: text/rfc822-headers\r\n\r\n");
				sb_str(&body, u.hdrs);
			}
		}
		else
			sb_str(&body, parts[i]);
		sb_str(&body, "\r\n");
	}
	sb_str(&body, "--");
	sb_str(&body, boundary);
	sb_str(&body, "--\r\n");
	if (body.err)
		goto done;

	/* Rebuild the DSN with its content headers (dropping the downstream DSN's
	** own Message-Instance / DKIM2-Signature) and the new body, then sign it
	** as a fresh message. */
	for (i = 0; i < dsn->em_nheaders; i++)
	{
		const char *f = dsn->em_headers[i];

		if (field_is(f, "message-instance") ||
		    field_is(f, "dkim2-signature"))
			continue;
		sb_str(&msg, f);
		sb_str(&msg, "\r\n");
	}
	sb_str(&msg, "\r\n");
	sb_add(&msg, body.p, body.len);
	if (msg.err)
		goto done;

	/* Bind the propagated DSN's envelope: MAIL FROM <>, RCPT TO the upstream. */
	{
		dkim2_sign_params_t sp2 = *sp;
		const char *rtv[1] = { u.upstream };

		sp2.sp_rt = rtv;
		sp2.sp_rt_count = 1;
		if (sign_as_new(&sp2, msg.p, msg.len, out, outlen) != 0)
			goto done;
	}
	if (upstream_mailfrom != NULL)
	{
		*upstream_mailfrom = u.upstream;
		u.upstream = NULL;
	}
	rc = 0;

  done:
	free(body.p);
	free(msg.p);
	free(boundary);
	for (i = 0; parts != NULL && i < nparts; i++)
		free(parts[i]);
	free(parts);
	undone_clear(&u);
	dkim2_eml_free(dsn);
	return rc;
}

/* ── authenticate ─────────────────────────────────────────────────────────── */

static int
set_result(dkim2_verify_result_t *out, dkim2_vstate_t st, const char *msg)
{
	free(out->vr_message);
	out->vr_state = st;
	out->vr_i = 0;
	out->vr_message = msg != NULL ? strdup(msg) : NULL;
	return 0;
}

int
dkim2_dsn_authenticate(const char *raw, size_t rawlen,
                       const dkim2_verify_opts_t *opts,
                       dkim2_verify_result_t *out)
{
	dkim2_eml_t *dsn = dkim2_eml_parse(raw, rawlen);
	dkim2_eml_t *emb = NULL;
	char *boundary = NULL;
	char **parts = NULL;
	size_t nparts = 0, emb_idx = (size_t) -1;
	dkim2_signature_t *dsn_top = NULL, *emb_top = NULL;
	char *rt = NULL, *rtdom = NULL;
	const char *ct = NULL;
	int headers_only = 0;
	size_t i;
	int rc = -1;

	memset(out, 0, sizeof *out);
	if (dsn == NULL)
		return -1;

	for (i = 0; i < dsn->em_nheaders; i++)
		if (field_is(dsn->em_headers[i], "content-type"))
		{
			ct = field_value(dsn->em_headers[i]);
			break;
		}
	if (ct == NULL || ci_strstr(ct, "multipart/report") == NULL)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "not a multipart/report DSN");
		goto done;
	}
	boundary = ct_boundary(ct);
	if (boundary == NULL ||
	    split_parts(dsn->em_body, dsn->em_bodylen, boundary, &parts,
	                &nparts) != 0)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "malformed DSN structure");
		goto done;
	}
	for (i = 0; i < nparts; i++)
	{
		if (ci_strstr(parts[i], "text/rfc822-headers") != NULL)
		{
			emb_idx = i;
			headers_only = 1;
			break;
		}
		if (ci_strstr(parts[i], "message/rfc822") != NULL)
		{
			emb_idx = i;
			break;
		}
	}
	if (emb_idx == (size_t) -1)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "no embedded original in DSN");
		goto done;
	}
	if (headers_only)
	{
		/* No body to recompute the body hash against -- the embedded chain
		** cannot be cryptographically re-verified here. */
		rc = set_result(out, DKIM2_V_PERMERROR,
		    "embedded original is headers-only (body unrecoverable)");
		goto done;
	}

	{
		const char *eb = part_body(parts[emb_idx]);

		emb = eb != NULL ? dkim2_eml_parse(eb, strlen(eb)) : NULL;
	}
	if (emb == NULL)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "cannot parse embedded original");
		goto done;
	}

	/* Verify the embedded original's own DKIM2 chain. */
	if (dkim2_verify((const char *const *) emb->em_headers, emb->em_nheaders,
	                 emb->em_body, emb->em_bodylen, opts, out) != 0)
		goto done;
	rc = 0;
	if (out->vr_state != DKIM2_V_PASS)
		goto done;	/* embedded chain failed: report that state as-is */

	/* The embedded chain verified.  Now bind the DSN to it: the DSN's own
	** top-signature d= must align with the embedded original's highest-i= rt=
	** (recipient) domain. */
	dsn_top = top_sig(dsn->em_headers, dsn->em_nheaders);
	emb_top = top_sig(emb->em_headers, emb->em_nheaders);
	if (dsn_top == NULL || dsn_top->sig_d == NULL)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "DSN is not DKIM2-signed");
		goto done;
	}
	if (emb_top == NULL || emb_top->sig_rt_count == 0)
	{
		rc = set_result(out, DKIM2_V_PERMERROR,
		    "embedded original has no rt= to align against");
		goto done;
	}
	rt = b64_decode_str(emb_top->sig_rt[0]);
	rtdom = rt != NULL ? addr_domain(rt) : NULL;
	if (rtdom == NULL)
	{
		rc = set_result(out, DKIM2_V_PERMERROR, "embedded rt= has no domain");
		goto done;
	}
	if (!dkim2_dsn_align(dsn_top->sig_d, rtdom))
		rc = set_result(out, DKIM2_V_FAIL,
		    "DSN d= is not aligned with the embedded original's rt= domain");
	else
		rc = set_result(out, DKIM2_V_PASS, "DKIM2 DSN authenticated");

  done:
	free(rt);
	free(rtdom);
	dkim2_signature_free(dsn_top);
	dkim2_signature_free(emb_top);
	free(boundary);
	for (i = 0; parts != NULL && i < nparts; i++)
		free(parts[i]);
	free(parts);
	dkim2_eml_free(emb);
	dkim2_eml_free(dsn);
	return rc;
}
