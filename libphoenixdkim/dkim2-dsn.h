/*
**  dkim2-dsn.h -- DKIM2 Delivery Status Notifications
**  (draft-ietf-dkim-dkim2-spec Section 12).
**
**  A DKIM2 DSN is a *safe* bounce: it is itself a DKIM2-signed message, so the
**  recipient can authenticate that the bounce really came from a hop on the
**  original delivery path rather than from a third party forging a "from the
**  next hop" failure (the anti-backscatter / anti-fake-bounce property that is a
**  headline motivation of DKIM2).  Generating one is an added *capability* --
**  Bron's "option 5" -- not a delivery-time MUST: a verifier or forwarder is
**  conformant without it, and an unverifiable message is rejected 5xx in-session
**  instead.
**
**  This module mirrors the reference Mail::DKIM2::DSN (generate / propagate) and
**  adds the inbound-authentication and alignment halves of Section 12.1.2.  It is
**  deliberately NOT a milter job: a milter only runs while an inbound SMTP
**  session is open, and the MTA's own async bounce generator never calls back
**  into it.  The DSN logic therefore lives here in the library plus the
**  phoenixdkim2-dsn CLI; how an MTA invokes that CLI on its bounce path (a
**  Postfix pipe(8) transport, a per-domain catchall alias, ...) is a
**  per-deployment integration question still open upstream -- see the
**  drift-watch note in docs/dkim2-dev-guide.md.
**
**  Three roles (Section 12 taxonomy):
**
**    * generate  -- an end MTA that accepted a message (sent 250) and must now
**                   bounce it builds a fresh DSN addressed back to the sender and
**                   signs it as a new message (exactly one Message-Instance and
**                   one DKIM2-Signature, MAIL FROM <>).
**    * propagate -- a forwarder whose onward hop rejected the message it relayed
**                   rebuilds the embedded original to the state it forwarded
**                   (undo its own Message-Instance modification, strip the
**                   DKIM2-Signature it added), re-addresses the DSN to the
**                   now-top mf=, and re-signs it as a new message (Section
**                   12.1.1).
**    * authenticate -- a receiver of an inbound DSN verifies the embedded
**                   original's chain and checks alignment (Section 12.1.2).
**
**  Alignment is the security predicate: a DSN's d= MUST be the same as, or a
**  subdomain of, the embedded original's highest-i= rt= (recipient) domain.  We
**  implement the strict same-or-subdomain reading: a DSN carries mf=<>, so the
**  usual forward-path mf= pivot is gone, and allowing d= *above* rt= would let a
**  hoster's apex key mint bounces for any customer subdomain under it.  The
**  predicate is isolated in dkim2_dsn_align() so it stays swappable while the WG
**  settles exactly what "aligned with" means.
*/

#ifndef PHOENIXDKIM_DKIM2_DSN_H
#define PHOENIXDKIM_DKIM2_DSN_H

#include <stddef.h>

#include "dkim2-sign.h"
#include "dkim2-verify.h"

/* Tunable text for a generated DSN; any member may be NULL for its default. */
typedef struct dkim2_dsn_params
{
	const char	*dp_reporting_mta;	/* Reporting-MTA dns; value */
	const char	*dp_status;		/* Status: (e.g. "5.7.1") */
	const char	*dp_action;		/* Action: (e.g. "failed") */
	const char	*dp_reason;		/* human text + Diagnostic-Code detail */
	const char	*dp_final_recipient;	/* Final-Recipient rfc822; value */
	const char	*dp_to;			/* bounce destination override; when
						** NULL, derived from the top sig mf=
						** else the original From: */
} dkim2_dsn_params_t;

/*
**  DKIM2_DSN_GENERATE -- build and sign a fresh DSN for an inbound message.
**
**  Produces a 3-part multipart/report (human text, message/delivery-status, the
**  original embedded as message/rfc822) addressed back to the sender, then signs
**  it as a NEW message: dkim2_sign over a chain-free message yields exactly one
**  Message-Instance (m=1) and one DKIM2-Signature (i=1).  sp->sp_mf should be
**  "<>" (the null sender) so the bounce cannot itself bounce.
**
**  When the inbound message is DKIM2-signed, sp->sp_domain MUST align with the
**  top signature's rt= domain (dkim2_dsn_align), otherwise generation fails with
**  -1; for an unsigned inbound there is no rt= to align against and the check is
**  skipped (best effort -- such a DSN is not a "safe" DSN).
**
**  Parameters:
**  	raw / rawlen -- the inbound message
**  	dp -- DSN text knobs (may be NULL for all defaults)
**  	sp -- signing params (sp_mf = "<>"; sp_domain chosen to align with rt=)
**  	out / outlen -- receive the malloc'd signed DSN (caller frees *out)
**  	send_to -- optional; receives a malloc'd copy of the bounce destination
**
**  Return value:
**  	0 on success, -1 on error (alignment failure, no destination, signing).
*/
extern int dkim2_dsn_generate(const char *raw, size_t rawlen,
                              const dkim2_dsn_params_t *dp,
                              const dkim2_sign_params_t *sp,
                              char **out, size_t *outlen, char **send_to);

/*
**  DKIM2_DSN_PROPAGATE -- propagate a received DSN upstream (Section 12.1.1).
**
**  Takes a multipart/report DSN that arrived for a message this forwarder
**  relayed, locates the embedded original (message/rfc822 or
**  text/rfc822-headers), undoes the forwarder's own outward modification (the
**  highest Message-Instance's recipe) and strips the DKIM2-Signature it added,
**  re-addresses the DSN to the MAIL FROM of the now-highest signature of the
**  rebuilt original, and re-signs the whole DSN as a new message.  If the
**  embedded body cannot be recovered (the top recipe declared "b":null, or the
**  part was already headers-only) the rebuilt original is emitted as
**  text/rfc822-headers.
**
**  As in generate, sp->sp_domain MUST align with the rebuilt original's now-top
**  rt= domain.
**
**  Parameters:
**  	raw / rawlen -- the received DSN
**  	sp -- signing params (sp_mf = "<>")
**  	out / outlen -- receive the malloc'd propagated DSN (caller frees *out)
**  	upstream_mailfrom -- optional; receives a malloc'd copy of the address the
**  	                     propagated DSN should be sent to
**
**  Return value:
**  	0 on success, -1 on error (not a DSN, no embedded original, no upstream
**  	signature to derive MAIL FROM, alignment failure, signing).
*/
extern int dkim2_dsn_propagate(const char *raw, size_t rawlen,
                               const dkim2_sign_params_t *sp,
                               char **out, size_t *outlen,
                               char **upstream_mailfrom);

/*
**  DKIM2_DSN_ALIGN -- the DSN alignment predicate (strict, swappable).
**
**  Returns 1 iff d is the same as, or a subdomain of, rt_domain (case-
**  insensitive, label-boundary aware), else 0.  Both arguments are bare domains.
*/
extern int dkim2_dsn_align(const char *d, const char *rt_domain);

/*
**  DKIM2_DSN_AUTHENTICATE -- authenticate an inbound DSN (Section 12.1.2).
**
**  Verifies the embedded original's DKIM2 chain and checks that the DSN's own
**  top-signature d= aligns with the embedded original's highest-i= rt= domain.
**  The result mirrors dkim2_verify: PASS only when the embedded chain verifies
**  and alignment holds; FAIL on a verified chain with misaligned d=; PERMERROR
**  when the message is not a well-formed DSN; otherwise the embedded chain's own
**  state.  out->vr_message is heap-allocated; free with
**  dkim2_verify_result_clear().
**
**  Parameters:
**  	raw / rawlen -- the inbound DSN
**  	opts -- verify options forwarded to dkim2_verify (may be NULL)
**  	out -- result (see dkim2-verify.h)
**
**  Return value:
**  	0 if a result was produced (inspect out->vr_state), -1 on internal error.
*/
extern int dkim2_dsn_authenticate(const char *raw, size_t rawlen,
                                  const dkim2_verify_opts_t *opts,
                                  dkim2_verify_result_t *out);

#endif /* PHOENIXDKIM_DKIM2_DSN_H */
