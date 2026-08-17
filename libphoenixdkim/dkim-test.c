/*
**  Copyright (c) 2005-2009 Sendmail, Inc. and its suppliers.
**    All rights reserved.
**
**  Copyright (c) 2009, 2010, 2012-2014, The Trusted Domain Project.
**    All rights reserved.
**
**  Copyright (c) 2026, PhoenixDKIM contributors. All rights reserved.
*/

#include "build-config.h"

/* system includes */
#include <sys/param.h>
#include <sys/types.h>
#include <arpa/nameser.h>
/* DKIM_PUTSHORT / DKIM_PUTLONG: drop-in replacements for the system
** PUTSHORT/PUTLONG (NS_PUT16/NS_PUT32) with explicit (unsigned char)
** casts on each byte store; the system macro body omits them, causing
** -Wconversion under strict builds. */
#define DKIM_PUTSHORT(s, cp) do { \
	uint16_t _dps = (uint16_t)(s); \
	*(cp)++ = (unsigned char)(_dps >> 8); \
	*(cp)++ = (unsigned char)(_dps); \
} while (0)
#define DKIM_PUTLONG(l, cp) do { \
	uint32_t _dpl = (uint32_t)(l); \
	*(cp)++ = (unsigned char)(_dpl >> 24); \
	*(cp)++ = (unsigned char)(_dpl >> 16); \
	*(cp)++ = (unsigned char)(_dpl >> 8); \
	*(cp)++ = (unsigned char)(_dpl); \
} while (0)
#include <netinet/in.h>
#include <assert.h>
#include <stdio.h>
#include <ctype.h>
#include <string.h>
#include <resolv.h>
#include <errno.h>

/* openssl includes */
# include <openssl/bio.h>
# include <openssl/rsa.h>
# include <openssl/evp.h>

/* libphoenixdkim includes */
#include "dkim-internal.h"
#include "dkim-types.h"
#include "dkim-keys.h"
#include "dkim-util.h"
#include "dkim-test.h"

/* libbsd if found */
#ifdef USE_BSD_H
# include <bsd/string.h>
#endif /* USE_BSD_H */

/* libstrl if needed */
#ifdef USE_STRL_H
# include <strl.h>
#endif /* USE_STRL_H */

/* definitions */
#define	TESTTTL			300
#define MAXPACKET		8192

/*
**  DKIM_TEST_DNS_FREE -- release a queued test DNS record and its strings
**
**  Parameters:
**  	dkim -- DKIM handle
**  	td -- record to free (may be NULL)
**
**  Return value:
**  	None.
*/

static void
dkim_test_dns_free(DKIM *dkim, struct dkim_test_dns_data *td)
{
	if (td == NULL)
		return;

	if (td->dns_query != NULL)
		DKIM_FREE(dkim, td->dns_query);
	if (td->dns_reply != NULL)
		DKIM_FREE(dkim, td->dns_reply);
	DKIM_FREE(dkim, td);
}

/*
**  DKIM_TEST_DNS_FLUSH -- release any test DNS replies still queued
**
**  Parameters:
**  	dkim -- DKIM handle
**
**  Return value:
**  	None.
**
**  Notes:
**  	Called from dkim_free() so replies queued with dkim_test_dns_put()
**  	but never dequeued do not leak.  A no-op in production, where no
**  	replies are ever queued.
*/

void
dkim_test_dns_flush(DKIM *dkim)
{
	struct dkim_test_dns_data *td;
	struct dkim_test_dns_data *next;

	assert(dkim != NULL);

	for (td = dkim->dkim_dnstesth; td != NULL; td = next)
	{
		next = td->dns_next;
		dkim_test_dns_free(dkim, td);
	}

	dkim->dkim_dnstesth = NULL;
	dkim->dkim_dnstestt = NULL;
}

/*
**  DKIM_TEST_DNS_PUT -- enqueue a DNS reply for automated testing
**
**  Parameters:
**  	dkim -- DKIM handle
**  	class -- class of the reply
**  	type -- type of the reply
**  	prec -- precedence (for MX replies)
**  	name -- name of the reply (i.e. the "question")
**  	data -- content of the reply
**
**  Return value:
**  	0 -- success
**  	-1 -- failure (e.g. malloc() failed)
*/

int
dkim_test_dns_put(DKIM *dkim, int class, int type, int prec,
                  const u_char *name, const u_char *data)
{
	struct dkim_test_dns_data *td;

	assert(dkim != NULL);
	assert(name != NULL);

	td = (struct dkim_test_dns_data *) DKIM_MALLOC(dkim, sizeof *td);
	if (td == NULL)
		return -1;
	memset(td, '\0', sizeof *td);

	td->dns_class = class;
	td->dns_type = type;
	td->dns_prec = prec;

	td->dns_query = dkim_strdup(dkim, name, 0);
	if (td->dns_query == NULL)
	{
		dkim_test_dns_free(dkim, td);
		return -1;
	}

	if (data != NULL)
	{
		td->dns_reply = dkim_strdup(dkim, data, 0);
		if (td->dns_reply == NULL)
		{
			dkim_test_dns_free(dkim, td);
			return -1;
		}
	}

	td->dns_next = NULL;

	if (dkim->dkim_dnstesth == NULL)
		dkim->dkim_dnstesth = td;
	else
		dkim->dkim_dnstestt->dns_next = td;

	dkim->dkim_dnstestt = td;

	return 0;
}

/*
**  DKIM_TEST_DNS_GET -- dequeue a DNS reply for automated testing
**
**  Parameters:
**  	dkim -- DKIM handle
**  	buf -- target buffer
**  	buflen -- bytes available at "buf"
**
**  Return value:
**  	-1 -- nothing queued
**  	other -- size of the reply
*/

size_t
dkim_test_dns_get(DKIM *dkim, u_char *buf, size_t buflen)
{
	int n;
	int len;
	uint32_t testttl;
	struct dkim_test_dns_data *td;
	u_char *cp;
	u_char *p;
	u_char *end;
	u_char answer[MAXPACKET];
	HEADER hdr;

	td = dkim->dkim_dnstesth;
	if (td == NULL)
		return (size_t)-1;

	dkim->dkim_dnstesth = td->dns_next;

	/* encode the reply */
	memset(&hdr, '\0', sizeof hdr);
	hdr.qdcount = htons(1);
	hdr.rcode = (td->dns_reply == NULL ? NXDOMAIN : NOERROR);
	hdr.ancount = (td->dns_reply == NULL ? htons(0) : htons(1));

	memcpy(answer, &hdr, sizeof hdr);

	cp = answer + HFIXEDSZ;
	end = answer + sizeof answer;

	/* repeat the question */
	n = dn_comp((char *) td->dns_query, cp, end - cp, NULL, NULL);
	if (n < 0)
	{
		dkim_test_dns_free(dkim, td);
		return (size_t)-1;
	}
	cp += n;
	/*
	**  Check cp < end explicitly first: end - cp is signed (ptrdiff_t),
	**  and a negative result cast to size_t becomes huge, masking an
	**  upstream overrun.
	*/
	if (cp >= end || (size_t) (end - cp) < 2 * sizeof(uint16_t))
	{
		dkim_test_dns_free(dkim, td);
		return (size_t)-1;
	}

	DKIM_PUTSHORT(td->dns_type, cp);
	DKIM_PUTSHORT(td->dns_class, cp);

	/* short-circuit? */
	if (hdr.rcode == NXDOMAIN)
	{
		dkim_test_dns_free(dkim, td);

		memcpy(buf, answer, buflen);

		return cp - answer;
	}

	/* the answer starts out the same way */
	n = dn_comp((char *) td->dns_query, cp, end - cp, NULL, NULL);
	if (n < 0)
	{
		dkim_test_dns_free(dkim, td);
		return (size_t)-1;
	}
	cp += n;

	/* see above: cp >= end short-circuits the signed ptrdiff comparison */
	if (cp >= end ||
	    (size_t) (end - cp) < 2 * sizeof(uint16_t) + sizeof(uint32_t))
	{
		dkim_test_dns_free(dkim, td);
		return (size_t)-1;
	}

	DKIM_PUTSHORT(td->dns_type, cp);
	DKIM_PUTSHORT(td->dns_class, cp);

	testttl = htonl(TESTTTL);
	DKIM_PUTLONG(testttl, cp);

	switch (td->dns_type)
	{
	  case T_TXT:
		/* figure out how many bytes we need total */
		n = strlen((char *) td->dns_reply);
		len = n + n / 255 + 1;
		/* see above: cp >= end short-circuits the signed ptrdiff comparison */
		if (cp >= end ||
		    (size_t) (end - cp) < (size_t) len + sizeof(uint16_t))
		{
			dkim_test_dns_free(dkim, td);
			return (size_t)-1;
		}
		DKIM_PUTSHORT(len, cp);

		/* write the buffer, inserting length bytes as needed */
		len = 0;
		p = td->dns_reply;
		while (n > 0)
		{
			if (len == 0)
			{
				len = MIN(255, n);
				*cp++ = (u_char)len;
			}
			*cp++ = *p++;
			n--;
			len--;
		}
		break;

	  case T_MX:
		/* see above: cp >= end short-circuits the signed ptrdiff comparison */
		if (cp >= end || (size_t) (end - cp) < sizeof(uint16_t))
		{
			dkim_test_dns_free(dkim, td);
			return (size_t)-1;
		}
		DKIM_PUTSHORT(td->dns_prec, cp);
		n = dn_comp((char *) td->dns_reply, cp, end - cp, NULL, NULL);
		if (n < 0)
		{
			dkim_test_dns_free(dkim, td);
			return (size_t)-1;
		}

		cp += n;
		break;

	  default:
		dkim_test_dns_free(dkim, td);
		return (size_t)-1;
	}

	dkim_test_dns_free(dkim, td);

	memcpy(buf, answer, buflen);

	return cp - answer;
}

/*
**  DKIM_TEST_KEY2 -- retrieve a public key and verify it against a provided
**                    private key, for a caller-specified signing algorithm
**
**  Parameters:
**  	lib -- DKIM library handle
**  	selector -- selector
**  	domain -- domain name
**  	key -- private key to verify (PEM format)
**  	keylen -- size of private key
**  	alg -- signing algorithm the key is expected to use; selects how the
**  	       public key is compared (RSA: DER SubjectPublicKeyInfo;
**  	       Ed25519: the raw 32-byte public key)
**  	dnssec -- DNSSEC result (may be NULL)
**  	err -- error buffer (may be NULL)
**  	errlen -- size of error buffer
**
**  Return value:
**  	1 -- keys don't match
**  	0 -- keys match (or no key provided)
**  	-1 -- error
*/

int
dkim_test_key2(DKIM_LIB *lib, char *selector, char *domain,
               char *key, size_t keylen, dkim_alg_t alg,
               int *dnssec, char *err, size_t errlen)
{
	int status = 0;
	DKIM_STAT stat;
	DKIM *dkim;
	DKIM_SIGINFO *sig;
	char buf[BUFRSZ];

	assert(lib != NULL);
	assert(selector != NULL);
	assert(domain != NULL);

	dkim = dkim_verify(lib, (const u_char *) "test", NULL, &stat);
	if (dkim == NULL)
	{
		if (err != NULL)
			strlcpy(err, dkim_getresultstr(stat), errlen);
		return -1;
	}

	snprintf(buf, sizeof buf, "v=1; d=%s; s=%s; h=x; b=x; a=x",
	         domain, selector);

	stat = dkim_process_set(dkim, DKIM_SETTYPE_SIGNATURE, (u_char *) buf,
	                        strlen(buf), NULL, FALSE, NULL);
	if (stat != DKIM_STAT_OK)
	{
		strlcpy(err, "syntax error on input", errlen);
		(void) dkim_free(dkim);
		return -1;
	}

	dkim->dkim_sigcount = 1;

	stat = dkim_siglist_setup(dkim);
	if (stat != DKIM_STAT_OK)
	{
		(void) dkim_free(dkim);
		return -1;
	}

	sig = dkim->dkim_siglist[0];

	dkim->dkim_user = dkim_strdup(dkim, (const u_char *) "nobody", 0);
	if (dkim->dkim_user == NULL)
	{
		(void) dkim_free(dkim);
		return -1;
	}

	stat = dkim_get_key(dkim, sig, TRUE);
	if (stat != DKIM_STAT_OK)
	{
		if (err != NULL)
		{
			const char *errstr;

			errstr = dkim_geterror(dkim);
			if (errstr != NULL)
			{
				strlcpy(err, errstr, errlen);
			}
			else
			{
				strlcpy(err, dkim_getresultstr(stat),
				        errlen);
			}
		}

		(void) dkim_free(dkim);
		return -1;
	}

	if (dnssec != NULL)
		*dnssec = dkim_sig_getdnssec(sig);

	if (key != NULL)
	{
		BIO *keybuf;
		EVP_PKEY *pkey;

		/* read the supplied private key (any algorithm) */
		keybuf = BIO_new_mem_buf(key, keylen);
		if (keybuf == NULL)
		{
			if (err != NULL)
			{
				strlcpy(err, "BIO_new_mem_buf() failed",
				        errlen);
			}

			(void) dkim_free(dkim);
			return -1;
		}

		pkey = PEM_read_bio_PrivateKey(keybuf, NULL, NULL, NULL);
		BIO_free(keybuf);
		if (pkey == NULL)
		{
			if (err != NULL)
			{
				strlcpy(err,
				        "PEM_read_bio_PrivateKey() failed",
				        errlen);
			}

			(void) dkim_free(dkim);
			return -1;
		}

		/*
		**  Derive the public key from the private key and compare it
		**  with the one published in DNS (sig->sig_key).  The
		**  comparison is algorithm-specific: RSA publishes a DER
		**  SubjectPublicKeyInfo, Ed25519 the raw 32-byte public key.
		**
		**  Ownership of "pkey" is handed to the DKIM_SIGINFO via
		**  sig_signature/sig_keytype below, so dkim_free() reclaims it;
		**  error paths after that point must not free it directly.
		*/

		switch (alg)
		{
		  case DKIM_SIGN_RSASHA1:
		  case DKIM_SIGN_RSASHA256:
		  {
			struct dkim_rsa *rsa;
			BIO *outkey;
			void *ptr;

			rsa = DKIM_MALLOC(dkim, sizeof(struct dkim_rsa));
			if (rsa == NULL)
			{
				EVP_PKEY_free(pkey);
				if (err != NULL)
				{
					snprintf(err, errlen,
					         "unable to allocate %zu byte(s)",
					         sizeof(struct dkim_rsa));
				}
				(void) dkim_free(dkim);
				return -1;
			}
			memset(rsa, '\0', sizeof(struct dkim_rsa));

			rsa->rsa_pkey = pkey;
			rsa->rsa_keysize = EVP_PKEY_get_size(pkey);
			sig->sig_signature = (void *) rsa;
			sig->sig_keytype = DKIM_KEYTYPE_RSA;

			outkey = BIO_new(BIO_s_mem());
			if (outkey == NULL)
			{
				if (err != NULL)
					strlcpy(err, "BIO_new() failed", errlen);
				(void) dkim_free(dkim);
				return -1;
			}

			status = i2d_PUBKEY_bio(outkey, rsa->rsa_pkey);
			if (status == 0)
			{
				BIO_free(outkey);
				if (err != NULL)
				{
					strlcpy(err, "i2d_PUBKEY_bio() failed",
					        errlen);
				}
				(void) dkim_free(dkim);
				return -1;
			}

			(void) BIO_get_mem_data(outkey, &ptr);

			if (BIO_number_written(outkey) == sig->sig_keylen)
				status = memcmp(ptr, sig->sig_key,
				                sig->sig_keylen);
			else
				status = 1;

			if (status != 0 && err != NULL)
				strlcpy(err, "keys do not match", errlen);

			BIO_free(outkey);

			break;
		  }

		  case DKIM_SIGN_ED25519SHA256:
		  {
			struct dkim_ed25519 *ed;
			/* an Ed25519 raw public key is 32 bytes */
			u_char rawkey[32];
			size_t rawkeylen = sizeof rawkey;

			ed = DKIM_MALLOC(dkim, sizeof(struct dkim_ed25519));
			if (ed == NULL)
			{
				EVP_PKEY_free(pkey);
				if (err != NULL)
				{
					snprintf(err, errlen,
					         "unable to allocate %zu byte(s)",
					         sizeof(struct dkim_ed25519));
				}
				(void) dkim_free(dkim);
				return -1;
			}
			memset(ed, '\0', sizeof(struct dkim_ed25519));

			ed->ed_pkey = pkey;
			sig->sig_signature = (void *) ed;
			sig->sig_keytype = DKIM_KEYTYPE_ED25519;

			if (EVP_PKEY_get_raw_public_key(pkey, rawkey,
			                                &rawkeylen) != 1)
			{
				if (err != NULL)
				{
					strlcpy(err,
					        "EVP_PKEY_get_raw_public_key() failed",
					        errlen);
				}
				(void) dkim_free(dkim);
				return -1;
			}

			if (rawkeylen == sig->sig_keylen)
				status = memcmp(rawkey, sig->sig_key,
				                sig->sig_keylen);
			else
				status = 1;

			if (status != 0 && err != NULL)
				strlcpy(err, "keys do not match", errlen);

			break;
		  }

		  default:
			EVP_PKEY_free(pkey);
			if (err != NULL)
			{
				strlcpy(err, "unsupported signature algorithm",
				        errlen);
			}
			(void) dkim_free(dkim);
			return -1;
		}
	}

	(void) dkim_free(dkim);

	return (status == 0 ? 0 : 1);
}

/*
**  DKIM_TEST_KEY -- retrieve a public key and verify it against a provided
**                   private key (assumes an RSA key)
**
**  Parameters:
**  	lib -- DKIM library handle
**  	selector -- selector
**  	domain -- domain name
**  	key -- private key to verify (PEM format)
**  	keylen -- size of private key
**  	dnssec -- DNSSEC result (may be NULL)
**  	err -- error buffer (may be NULL)
**  	errlen -- size of error buffer
**
**  Return value:
**  	1 -- keys don't match
**  	0 -- keys match (or no key provided)
**  	-1 -- error
**
**  Notes:
**  	Thin wrapper around dkim_test_key2() preserved for callers that
**  	predate algorithm selection; assumes DKIM_SIGN_RSASHA256.
*/

int
dkim_test_key(DKIM_LIB *lib, char *selector, char *domain,
              char *key, size_t keylen, int *dnssec, char *err, size_t errlen)
{
	return dkim_test_key2(lib, selector, domain, key, keylen,
	                      DKIM_SIGN_RSASHA256, dnssec, err, errlen);
}
