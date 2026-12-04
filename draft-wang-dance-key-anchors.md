---
title: "Hash-Based Key Commitment Anchors for DANE"
abbrev: "DANE Key Anchors"
category: exp
docname: draft-wang-dance-key-anchors-latest
submissiontype: IETF
number:
date:
consensus: false
v: 3
area: "Security"
workgroup: "DANE Authentication for Network Clients Everywhere"
keyword:
 - DANE
 - post-quantum
 - Merkle tree
 - key rotation
author:
 -
    fullname: Jian Sheng Wang
    organization: ACE Labs
    email: contact@acechain.io

normative:
  RFC2119:
  RFC8174:
  RFC4648:
  RFC5280:
  RFC6698:
  RFC7671:
  RFC8552:
  RFC8615:
  RFC9162:
  FIPS205:
    title: "Stateless Hash-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.205
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: 205

informative:
  RFC6962:
  RFC7469:
  RFC7942:
  RFC8484:
  RFC9364:
  I-D.ietf-plants-merkle-tree-certs:
  I-D.ietf-tls-trust-anchor-ids:
  TACK:
    title: "Trust Assertions for Certificate Keys"
    target: https://datatracker.ietf.org/doc/draft-perrin-tls-tack/
    author:
      - name: Moxie Marlinspike
      - name: Trevor Perrin
    date: 2013-01
  FIPS204:
    title: "Module-Lattice-Based Digital Signature Standard"
    target: https://doi.org/10.6028/NIST.FIPS.204
    author:
      org: National Institute of Standards and Technology
    date: 2024-08
    seriesinfo:
      FIPS: 204
  ACE-SUBSTRATE:
    title: "ace-substrate"
    target: https://github.com/hayekw/ace-substrate
    author:
      org: ACE Labs
    date: 2026

--- abstract

DANE binds a TLS server key to a domain name through a DNSSEC-signed TLSA
record. DNSSEC itself still relies on classical signatures, so an attacker
able to forge them, for example with a cryptographically relevant quantum
computer, can publish a TLSA record for a key of its own. This document
specifies a key commitment anchor: a Merkle tree, built with a hash function
only, over the public keys a domain owner will use, including keys of
algorithms it will switch to later. A client pins the tree root once. After
that, the server proves each new key with an inclusion proof of a few hundred
bytes, and the owner revokes keys or hands over to a new anchor with
statements signed by a stateless hash-based signature (SLH-DSA) whose key is
itself a leaf of the tree. Key rotation and algorithm migration then no
longer depend on the security of DNSSEC at the time they happen. Anchors
coexist with ordinary TLSA records and can be bound to a CA-issued
certificate for the first pin.

--- middle

# Introduction

DANE {{RFC6698}} {{RFC7671}} lets a domain owner publish, in DNSSEC-signed
TLSA records, which keys its servers use. Every change of key, and every
change of signature algorithm, is a new TLSA record whose authenticity rests
on DNSSEC at the time of the change. DNSSEC {{RFC9364}} today uses RSA and
elliptic-curve signatures throughout the delegation chain. Post-quantum
DNSSEC is being studied, but it has to be deployed in every zone from the
root down before it protects a given name.

An attacker who can forge DNSSEC signatures can publish a TLSA record for a
key of its own and impersonate the server to any DANE client. This is true
even when the server's own key is a post-quantum key such as ML-DSA
{{FIPS204}}: the weak link is the record that names the key.

This document lets a domain owner commit, ahead of time and with a hash
function only, to the keys it will use. When the owner derives its keys
deterministically from one secret, it can compute today the public keys it
will use in the future, for several algorithms and several rotation steps,
and commit to all of them in a Merkle tree {{RFC9162}}. A client pins the
32-byte root once, while DNSSEC, or a certificate issued under the Web PKI,
is still trustworthy. Afterwards a server key is accepted only with an
inclusion proof to the pinned root. A forged TLSA record does not help an
attacker, because it cannot produce an inclusion proof for its own key
without a second preimage of the hash function.

One leaf of the tree is an SLH-DSA {{FIPS205}} public key. Statements signed
with it revoke committed keys, authorize keys outside the tree (for example
of an algorithm that did not exist when the tree was built), and hand over
to a new anchor. SLH-DSA is stateless, so restoring the owner's secret from
a backup cannot lead to the reuse of one-time keys.

## Relation to Other Work

TACK {{TACK}} let a site pin a signing key that endorsed its TLS keys. HTTP
Public Key Pinning {{RFC7469}} let a site pin keys, including backup keys,
in browsers, and was withdrawn from browsers because operators locked
themselves out and attackers could pin their own keys. Both rest on
classical signatures. This document differs in that the endorsement of
routine keys is a hash-based commitment fixed in advance, the only signing
key is a stateless hash-based one, and revocations are monotone in the
client's pin. {{security-considerations}} discusses the pinning risks.

Merkle Tree Certificates {{I-D.ietf-plants-merkle-tree-certs}} also use
Merkle trees, to shrink post-quantum certificates issued by certification
authorities to relying parties such as browsers, negotiated with Trust
Anchor Identifiers {{I-D.ietf-tls-trust-anchor-ids}}. The two are
complementary: Merkle Tree Certificates authenticate the CA's view of a
name for clients that trust a root program, whereas a key commitment anchor
lets the domain owner itself vouch for its future keys to clients that
pinned it, without a third party at each rotation.

## Applicability

This mechanism is meant for clients that the owner of a name can expect to
implement it: agents and services that authenticate each other across
organizations, and DANE clients such as mail transfer agents. It is not
proposed for general web browsers, for the reasons given in
{{pinning-risks}}.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

Owner:
: The holder of the secret from which the committed keys are derived, who
  publishes the anchor.

Context:
: A label that names the purpose of a key, for example "tls-server". Keys
  of different contexts are different keys.

Statement key:
: The SLH-DSA-SHA2-128s key committed in the last leaf of the tree.

Pin:
: What a client stores about an anchor ({{pin}}).

F(x):
: The two-byte big-endian length of the octet string x followed by x.

BE64(n):
: The eight-byte big-endian encoding of n.

# The Commitment Tree

## Leaves

Each committed key is one leaf. Its leaf hash is

~~~
leaf = SHA-256(0x00 || "KEY-ANCHOR-LEAF-V1" || F(alg) || F(context)
               || BE64(index) || F(pk))
~~~

where alg is the name of the signature algorithm ("ML-DSA-44",
"ML-DSA-65", "ML-DSA-87", "Ed25519", "P-256", or another registered name),
index distinguishes successive keys of the same algorithm and context, and
pk is the raw public key: the subjectPublicKey BIT STRING contents of the
key's SubjectPublicKeyInfo {{RFC5280}}.

The owner chooses which keys to commit. It SHOULD commit several indices
per algorithm, so that routine rotation does not need a statement. The last
leaf MUST be the statement key, with alg "SLH-DSA-SHA2-128s", the context of
the tree, and index 0.

## Tree

The tree is the Merkle Tree Hash of RFC 9162, Section 2.1.1, over the leaf
hashes in order, with interior nodes SHA-256(0x01 || left || right). The
anchor is the pair (root, size), where size is the number of leaves.
Inclusion proofs are generated and verified as in RFC 9162, Sections
2.1.3.1 and 2.1.3.2.

RFC 9162 inclusion proofs do not bind the tree size: one path can verify
against the same root for several sizes. This does not weaken the anchor,
because each leaf hash binds its algorithm, context, index and key, and the
client pins the size together with the root.

# DNS Records

## Anchor Record

The anchor is published as a TXT record at the underscored name
"_keyanchor" below the server's name:

~~~
_keyanchor.example.com. IN TXT
    "v=ka1; h=sha256; size=321; root=<64 hex digits>"
~~~

The fields are separated by "; ", each appears exactly once, and the
record MUST be rejected otherwise. size MUST NOT be 0.

## Proof Records

Each key in use is published with its inclusion proof as a TXT record at
"_keyproof" below the server's name. More than one record exists while
keys overlap during a rotation.

~~~
_keyproof.example.com. IN TXT
    "v=kp1; alg=ML-DSA-65; ctx=tls-server; index=0; leaf=64; "
    "path=<hex>"
~~~

path is the concatenation of the proof's hashes. Records longer than 255
octets are split into several character-strings, which clients join in
order. The authenticity of a proof comes from the hash function, not from
DNSSEC; proofs MAY also be distributed by other means.

# Statements

## Format

A statement is signed by the statement key over

~~~
BE8(1) || root || BE64(size) || BE64(seq) || F(context)
|| BE16(n) || n * (F(alg) || BE64(min_index))
|| BE16(m) || m * (F(alg) || BE64(index) || SHA-256(pk))
|| BE8(0), or BE8(1) || root' || BE64(size')
~~~

The three parts after the context are the revocations, the
authorizations, and the optional next anchor.

with the context string "KEY-ANCHOR-STMT-V1" and hedged signing as
defined in {{FIPS205}}. root and size name the anchor the statement belongs
to. A statement file carries BE32 of the length of the signed bytes, the
signed bytes, the statement key (32 octets), BE64 of its leaf index, one
octet giving the number of path hashes, the path, and the 7856-octet
signature.

Statements are published at the well-known URI
`https://<name>/.well-known/key-anchor/statement` {{RFC8615}}.

## Meaning

- A revocation (alg, min_index) refuses every key of that algorithm with a
  smaller index, whether proved in the tree or authorized.
- An authorization admits one key outside the tree. Authorizations hold
  only while the statement that grants them is the latest one.
- A next anchor hands over to another tree. Revocations carry over to it.

An owner MUST repeat in every statement all revocations it has issued
under the anchor and its predecessors. It MUST NOT sign a revocation for an
algorithm name that is neither committed in the tree nor authorized in the
same statement, since names are compared exactly and a misspelt name would
revoke nothing.

# Client Processing {#client-processing}

## Pin

A client keeps, per name, a pin: the anchor it trusts, the highest
statement sequence number it has accepted, and per algorithm the lowest
index still valid. The lowest valid indices never decrease.

## First Pin

A client takes a first pin from the anchor record when it can authenticate
that record. Two ways are defined:

1. The record is validated with DNSSEC.
2. A certificate for the server name, valid under the client's Web PKI
   trust anchors, contains the DNS name `<label>.<server name>`
   as a subjectAltName, where label is "ka-" followed by the base32
   encoding {{RFC4648}} in lower case without padding of
   SHA-256("KEY-ANCHOR-LABEL-V1" || root || BE64(size)). Wildcard names
   MUST NOT match. The certificate authority validates control of that name
   and Certificate Transparency {{RFC6962}} logs it, which makes the
   binding public.

## Verifying a Key

To check a server key, a client:

1. Takes the algorithm, context, index, leaf index and path from a proof
   record, or, for an authorized key, from configuration.
2. If it has a statement, verifies that the statement names the pinned
   anchor, that the statement key is the last leaf of the pinned tree, that
   the signature is valid, that seq is not lower than the pinned one, and
   that the statement repeats every revocation in the pin. It refuses the
   statement otherwise.
3. Refuses the key if its index is below the lowest valid index of its
   algorithm in the pin or in the statement.
4. Accepts the key if the path proves it in the pinned tree or in the tree
   the statement hands over to, or if the statement authorizes it.
5. On acceptance with a statement, records its sequence number, merges its
   revocations, and replaces the pinned anchor with the next anchor when
   the statement names one.

A client MUST NOT accept the statement key as a server key. A client
SHOULD also perform ordinary DANE validation {{RFC7671}}; this mechanism
adds a check and does not replace it.

# Coexistence with DANE

A server publishes its TLSA records as usual. Clients that do not implement
this document ignore "_keyanchor" and "_keyproof". Implementations of this
document check, in addition to DANE, that the server key is committed or
authorized under the pinned anchor.

# Security Considerations

## Strength

Second preimages of SHA-256 cost about 2^128 operations with Grover's
algorithm. SLH-DSA-SHA2-128s is in NIST security category 1. The anchor is
no stronger than the owner's secret: when it is compromised, every committed
key and the statement key are compromised, and the owner can recover only by
publishing a new anchor, which clients can authenticate only by the means of
the first pin.

## First Pin

A client is protected only after its first pin. An attacker who controls
the DNS, or who obtains a misissued certificate that carries an anchor
label, before the first pin can make the client pin its own anchor. The
certificate route makes such an attack visible in Certificate Transparency
logs; the DNSSEC route does not.

## Revocation Freshness

A client that never obtains a statement keeps accepting the keys it
revokes. Statements are signed, so an attacker can withhold them but not
forge them, and the pin prevents rollback to an older statement or to one
that drops a revocation. Clients SHOULD fetch statements regularly.

## Pinning Risks {#pinning-risks}

Pinning lets an owner lock out its own clients when it loses the secret and
its backups, and lets an attacker who briefly controls the name pin its own
anchor. Owners MUST keep an offline backup of the secret. Clients SHOULD
give pins a lifetime after which a new first pin is taken, and MUST offer a
way to remove a pin.

## Unsigned Channels

Proof records and statements need no confidentiality or integrity from the
channel that carries them. Fetching them reveals which names a client
checks to its DNS resolver; clients that use DNS over HTTPS {{RFC8484}}
reveal them to that resolver.

# IANA Considerations

IANA is asked to add the following entries to the "Underscored and Globally
Scoped DNS Node Names" registry {{RFC8552}}:

| RR Type | _NODE NAME | Reference |
|---|---|---|
| TXT | _keyanchor | This document |
| TXT | _keyproof | This document |

IANA is asked to register the well-known URI suffix "key-anchor" in the
"Well-Known URIs" registry {{RFC8615}}, with status "provisional" and this
document as the reference.

# Implementation Status

This section records the status of known implementations at the time of
writing, following {{RFC7942}}, and is to be removed before publication.

The ace-substrate project {{ACE-SUBSTRATE}} (Apache-2.0) implements
anchor construction, proofs, statements, pins, the certificate binding, a
command-line tool, a C library, a WebAssembly module and a prototype
Firefox extension. It derives all committed keys from one 256-bit secret. It
predates this document and uses the record names "_ace-anchor" and
"_ace-proof", the record versions "ace-anchor1" and "ace-proof1", the
field name "domain" for the context, and "ACE-ANCHOR" in place of
"KEY-ANCHOR" in the domain separation strings; it will follow this
document's names. It has not had an independent security review.

--- back

# Acknowledgments
{:numbered="false"}

TODO.
