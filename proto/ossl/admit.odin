// SPDX-FileCopyrightText: 2026 Cosinium
// SPDX-License-Identifier: Apache-2.0

package ossl

import "core:strings"
import "core:time"

// A second look at the client certificate of a server session, at the point
// where the server admits the session. The verify callbacks of the context
// judged the certificate with the lists that the context had at that time. A
// list can change after that: between the start of the session and the verify
// step, or between the verify step and the admission (the key-method message,
// or the late reply of a login check). `tls_session_rejudge` closes that gap.
//
// - It acts only on a certificate that a chain check accepted
//   (`tls_peer_proof` is `.Chain`). A certificate that a pin accepted, `.Pinned`
//   and `.None` are not judged, as in the verify path.
// - The block list and the CRL file have a revision. If the revision of the
//   list in force is the one that the session was created with, nothing is
//   done. Otherwise the leaf is judged with the list in force:
//   - a lost list refuses, as in the verify path;
//   - the block list: the serial of the leaf is searched in the list;
//   - the CRL file: the leaf is looked up in the CRLs of its issuer, and a CRL
//     of that issuer that has expired refuses. Only the leaf is judged here (the
//     verify path judges the whole chain) and the signature of a CRL is not
//     checked again.
// - A directory of serial numbers (`revoked_check`) has no revision: the leaf
//   is asked about each time.
// - A failure is recorded as a failed handshake would record it:
//   `tls_cert_revoked`, `tls_crl_failed` and `tls_last_error` give the reason
//   and the text. The session is then `.Failed` and the caller drops it.
//
// Runs on the thread that runs the handshakes and does not change a context.

// The lists in force now, as the caller holds them. The slices are borrowed.
Lists_Now :: struct {
	// `blocked-serials`: set, the revision of the list, the list (sorted, as
	// `blocked_parse` gives it) and whether it is lost.
	block:          bool,
	block_revision: u64,
	block_keys:     []Serial_Key,
	block_lost:     bool,
	// `crl-verify` with a file: set, the revision, the CRLs in PEM, lost.
	crl:            bool,
	crl_revision:   u64,
	crl_pem:        []u8,
	crl_lost:       bool,
	// `crl-verify DIR dir`: asked about the leaf (depth 0). `revoked_user`
	// goes to it.
	revoked_check:  Revoked_Check,
	revoked_user:   rawptr,
}

// True if the session may go on. False: the certificate is on a list in force,
// or a list is lost; the session has the reason and the text, and its state is
// `.Failed`.
tls_session_rejudge :: proc(s: ^Tls_Session, now: ^Lists_Now) -> bool {
	if s.ssl == nil || s.state != .Established || tls_peer_proof(s) != .Chain {
		return true
	}
	block_new := now.block && s.block_rev != now.block_revision
	crl_new := now.crl && s.crl_rev != now.crl_revision
	if !block_new && !crl_new && now.revoked_check == nil {
		return true
	}
	x := peer_cert(s) // our reference
	if x == nil {
		return true
	}
	defer X509_free(x)

	// The same order as `chain_verify`: lost block list, CRL, then the serial.
	if block_new && now.block_lost {
		return refuse(s, Verify_Note{set = true, block_lost = true, err = X509_V_ERR_UNABLE_TO_GET_CRL})
	}
	if crl_new && now.crl_lost {
		return refuse(s, Verify_Note{set = true, lost = true, err = X509_V_ERR_UNABLE_TO_GET_CRL})
	}
	revoked := false
	if crl_new && !now.crl_lost {
		switch crl_pem_look(now.crl_pem, x) {
		case .Clear:
		case .Listed:
			revoked = true
		case .Expired:
			note := Verify_Note {
				set = true,
				err = X509_V_ERR_CRL_HAS_EXPIRED,
			}
			fill_note_cert(&note, x)
			return refuse(s, note)
		}
	}
	if !revoked && now.revoked_check != nil {
		serial: [SERIAL_DEC_MAX]u8
		n, ok := serial_decimal(x, &serial)
		revoked = !ok || now.revoked_check(string(serial[:n]), 0, now.revoked_user)
	}
	if revoked {
		note := Verify_Note {
			set = true,
			err = X509_V_ERR_CERT_REVOKED,
		}
		fill_note_cert(&note, x)
		return refuse(s, note)
	}
	if block_new {
		key, ok := serial_key_of(x)
		if !ok {
			note := Verify_Note {
				set  = true,
				err  = X509_V_ERR_CERT_REJECTED,
				rule = .Block_Serial,
			}
			fill_note_cert(&note, x)
			return refuse(s, note)
		}
		if block_find(now.block_keys, key) {
			note := Verify_Note {
				set     = true,
				err     = X509_V_ERR_CERT_REVOKED,
				blocked = true,
			}
			fill_note_cert(&note, x)
			return refuse(s, note)
		}
	}
	return true
}

// Fails the session as a verify callback that set `note` would have. A
// close_notify goes out first, so the peer learns that we end the session.
@(private = "file")
refuse :: proc(s: ^Tls_Session, note: Verify_Note) -> bool {
	tls_shutdown(s)
	verify_note = note
	s.state = .Failed
	s.verify_err = int(note.err)
	s.rule_failed = note.rule != .None
	s.blocked = note.blocked
	verify_text(s, int(note.err))
	verify_note = {}
	return false
}

@(private = "file")
Crl_Look :: enum {
	Clear,
	Listed, // a CRL of the issuer lists the certificate, or the text cannot be read
	Expired, // a CRL of the issuer is past its next update
}

// Looks at the CRLs of `pem` that were issued by the issuer of `x`. A text
// with no CRL, or with one that cannot be read, counts as a listing: a broken
// list refuses (the engine never keeps one, `add_crls` has the same rule).
@(private = "file")
crl_pem_look :: proc(pem: []u8, x: X509) -> (res: Crl_Look) {
	bio := pem_bio(pem)
	if bio == nil {
		ERR_clear_error()
		return .Listed
	}
	defer BIO_free(bio)
	issuer := X509_get_issuer_name(x) // borrowed
	now := time.to_unix_seconds(time.now())
	count := 0
	for {
		crl := PEM_read_bio_X509_CRL(bio, nil, no_password, nil)
		if crl == nil {
			break
		}
		count += 1
		if X509_NAME_cmp(X509_CRL_get_issuer(crl), issuer) == 0 {
			entry: rawptr
			if X509_CRL_get0_by_cert(crl, &entry, x) == 1 {
				res = .Listed
			} else if res == .Clear {
				if t := X509_CRL_get0_nextUpdate(crl); t != nil {
					if data := ASN1_STRING_get0_data(t); data != nil {
						next, ok := asn1_time_unix(data[:max(int(ASN1_STRING_length(t)), 0)])
						if ok && next < now {
							res = .Expired
						}
					}
				}
			}
		}
		X509_CRL_free(crl)
		if res == .Listed {
			break
		}
	}
	ERR_clear_error()
	if res != .Listed && (count == 0 || count != strings.count(string(pem), CRL_MARKER)) {
		return .Listed
	}
	return res
}
