# Testing DKIM2 (for enthusiasts)

> **Status: experimental.** DKIM2 is an unfinished IETF draft
> (`draft-ietf-dkim-dkim2-spec-03`), off by default, and its tag and header
> details *will* change. This page is for people who want to *interop-test* a
> DKIM2 build against the reference implementation. It is **not** a production
> deployment guide — do not point real mail flow at it. For the design and the
> tracked spec, see [DKIM2 Support](DKIM2.md).

DKIM2 replaces DKIM1's single detached signature with a **chain of per-hop
signatures**, each binding the SMTP envelope it saw, the current hashes, and
all prior signatures. That changes what an MTA has to guarantee: PhoenixDKIM's
signature must be the **last** thing to touch an outbound message and its
verification the **first** on inbound — and because *every* hop signs and
re-signs, that constraint now applies on your box even as a middle hop, not
just at the origin.

## What you need

- A PhoenixDKIM built with DKIM2 support (the build enables it automatically
  when cJSON is present).
- A domain whose DNS you control, with a published DKIM2 key. Key publication
  is covered in [DKIM2 Support](DKIM2.md).
- Postfix (the wiring below is Postfix-specific; the same principles apply to
  Sendmail/Exim).

You can also exercise the whole chain **offline**, with no MTA at all, using the
command-line tools — see [Offline testing](#offline-testing) below.

## Wiring Postfix for DKIM2

Two things make DKIM2 different from a DKIM1 milter setup: the signer must run
**last** on the way out, and **nothing** may re-encode the message after it is
signed. Milter ordering handles the first; it cannot handle the second, because
Postfix's 8bit→7bit MIME down-conversion runs in the *delivery* agent, after
every milter. You must disable that conversion as well.

### 1. Milter order: verify first inbound, sign last outbound

The same milter list means opposite things on the two paths, so set it
per-service in `master.cf` rather than globally. Put PhoenixDKIM **first** on
the inbound `smtpd` (verify before anything mutates the bytes) and **last** on
the submission services (sign after every other milter's changes):

```
# main.cf — inbound (port 25): PhoenixDKIM verifies first
smtpd_milters = unix:/run/phoenixdkim/phoenixdkim.sock, inet:127.0.0.1:11332

# master.cf — submission (587) and submissions (465): PhoenixDKIM signs last
submission inet n - n - - smtpd
  -o milter_macro_daemon_name=ORIGINATING
  -o { smtpd_milters=inet:127.0.0.1:11332, unix:/run/phoenixdkim/phoenixdkim.sock }
```

`milter_macro_daemon_name=ORIGINATING` on the submission services is what tells
the milter to *sign* rather than *verify*.

### 2. Disable 8bit→7bit conversion after signing

A transport conversion after signing breaks the signature. Postfix does the
8bit→7bit down-conversion in the delivery agent (it is the only component that
knows whether the destination advertises 8BITMIME), so setting it on the
inbound `smtpd` has **no effect**. Set it where delivery happens — globally is
fine because all DKIM2 outbound is signed:

```
# main.cf
disable_mime_output_conversion = yes
```

Trade-off: a genuinely 7bit-only downstream hop then receives raw 8bit rather
than a down-converted copy. In practice 8BITMIME is universal, so this is safe.

### 3. Sign your own bounces (DSNs)

DKIM2 Delivery Status Notifications (spec §12) are freshly signed with
`MAIL FROM <>`. Route Postfix's own bounces through the milter so it can sign
them:

```
# main.cf
internal_mail_filter_classes = bounce
non_smtpd_milters = unix:/run/phoenixdkim/phoenixdkim.sock
```

Keep `non_smtpd_milters` **sign-only** (PhoenixDKIM alone, no content filter) so
it never re-injects.

### 4. Do not strip signed headers

`header_checks` in `cleanup(8)` run **after** the milters, so anything they
remove is removed *after* signing — and a removed signed header breaks the
signature. PhoenixDKIM's DKIM2 signature covers all headers except a skip-list
(`Received`, `Return-Path`, `Delivered-To`, `Authentication-Results`, every
`X-*`, every `ARC-*`, and the DKIM/DKIM2 structures). Stripping those is safe;
stripping anything else — **`User-Agent` is the common trap**, as it is *not*
skip-listed — will break verification intermittently. Audit any
`submission_header_cleanup` against that list.

## Testing against the reference reflector

The interop project runs a public reflector at `dkim2.com`. Send a message
through your submission service to **`reflector-both@dkim2.com`**; it verifies
your chain, applies a modifying re-sign, and reflects the result back to you.
Then read the `Authentication-Results` your own inbound verifier stamped.

A healthy round-trip shows a passing DKIM2 chain:

```
Authentication-Results: mail.example.com; dkim2=pass
X-DKIM2-Reflector: mode=both; auth=pass; signed=yes
```

A common failure and what it means:

```
Authentication-Results: mail.example.com; dkim2=permerror
X-DKIM2-Info: ... action=verify=fail (mf= is not a bracketed RFC5321
    reverse-path at i=1 (spec 7.5))
X-DKIM2-Reflector: mode=both; auth=fail; signed=no
```

Here the reflector rejected your signature, so it declined to add its own
(`signed=no`) and the returned chain is incomplete — hence `permerror` at your
end. Note that classic `dkim=fail ("body hash did not verify")` for *your* own
domain on a reflected message is **expected**: the reflector modifies the body,
which DKIM1 cannot survive and DKIM2's recipe mechanism is designed to handle.

## Offline testing

You do not need an MTA to exercise the chain. The command-line tools read a
message on stdin and let you drive each step:

- `phoenixdkim2-sign` — add a Message-Instance and DKIM2-Signature.
- `phoenixdkim2-verify` — walk and verify a chain.
- `phoenixdkim2-undo` — reverse a modifying re-sign (the inverse of a hop's edit).
- `phoenixdkim2-dsn` — generate or propagate a Delivery Status Notification.

See their man pages, and [the developer guide](dkim2-dev-guide.md) for the
library API behind them.
