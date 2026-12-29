package jc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

func hexOctets(b []byte) string { return strings.ReplaceAll(fmt.Sprintf("% x", b), " ", ":") }
func distinguishedName(n pkix.Name) map[string]any {
	result := map[string]any{}
	for key, values := range map[string][]string{"country_name": n.Country, "organization_name": n.Organization, "organizational_unit_name": n.OrganizationalUnit, "locality_name": n.Locality, "state_or_province_name": n.Province, "street_address": n.StreetAddress, "postal_code": n.PostalCode} {
		if len(values) == 1 {
			result[key] = values[0]
		} else if len(values) > 1 {
			result[key] = values
		}
	}
	var common, serials, serialText, emails []string
	for _, attr := range n.Names {
		v, ok := attr.Value.(string)
		if !ok {
			continue
		}
		switch attr.Type.String() {
		case "2.5.4.3":
			common = append(common, v)
		case "2.5.4.5":
			serials = append(serials, hexOctets([]byte(v)))
			serialText = append(serialText, v)
		case "1.2.840.113549.1.9.1":
			emails = append(emails, v)
		}
	}
	for key, values := range map[string][]string{"common_name": common, "serial_number": serials, "serial_number_str": serialText, "email_address": emails} {
		if len(values) == 1 {
			result[key] = values[0]
		} else if len(values) > 1 {
			result[key] = values
		}
	}
	return result
}
func algorithm(name string, param any) map[string]any {
	return map[string]any{"algorithm": name, "parameters": param}
}
func signatureAlgorithm(a x509.SignatureAlgorithm) map[string]any {
	name := strings.ToLower(a.String())
	left, right, ok := strings.Cut(name, "-")
	if ok {
		if left == "ecdsa" {
			name = right + "_" + left
		} else {
			name = left + "_" + right
		}
	}
	return algorithm(name, nil)
}
func publicInfo(key any) map[string]any {
	info := map[string]any{}
	switch k := key.(type) {
	case ed25519.PublicKey:
		info["algorithm"] = algorithm("ed25519", nil)
		info["public_key"] = hexOctets(k)
	case *ecdsa.PublicKey:
		curve := map[string]string{"P-224": "secp224r1", "P-256": "secp256r1", "P-384": "secp384r1", "P-521": "secp521r1"}[k.Curve.Params().Name]
		info["algorithm"] = algorithm("ec", curve)
		if encoded, err := k.Bytes(); err == nil {
			info["public_key"] = hexOctets(encoded)
		}
	case *rsa.PublicKey:
		info["algorithm"] = algorithm("rsa", nil)
		info["public_key"] = map[string]any{"modulus": hexOctets(k.N.Bytes()), "public_exponent": k.E}
	default:
		data, err := x509.MarshalPKIXPublicKey(key)
		if err == nil {
			info["public_key"] = hexOctets(data)
		}
	}
	return info
}
func dates(row map[string]any, key string, t time.Time) {
	if t.IsZero() {
		row[key] = nil
		return
	}
	row[key] = t.Unix()
	row[key+"_iso"] = t.UTC().Format("2006-01-02T15:04:05-07:00")
}
func ext(id string, critical bool, value any) map[string]any {
	return map[string]any{"extn_id": id, "critical": critical, "extn_value": value}
}
func certificate(c *x509.Certificate) any { return certificateInfo(c, publicInfo(c.PublicKey)) }
func certificateInfo(c *x509.Certificate, key object) any {
	sig := signatureAlgorithm(c.SignatureAlgorithm)
	valid := map[string]any{}
	dates(valid, "not_before", c.NotBefore)
	dates(valid, "not_after", c.NotAfter)
	// crypto/x509 ignores extensions on a v1 certificate. Offline inspection
	// still reports the explicitly tagged extension sequence when present.
	extensions := extensionsOf(c.Extensions)
	if c.Version == 1 && len(extensions) == 0 {
		for _, field := range derSequence(c.RawTBSCertificate) {
			if field.Class != 2 || field.Tag != 3 {
				continue
			}
			var values []pkix.Extension
			if _, err := asn1.Unmarshal(field.Bytes, &values); err == nil {
				extensions = extensionsOf(values)
			}
		}
	}
	serial := hexOctets(c.SerialNumber.Bytes())
	if serial == "" {
		serial = "00"
	}
	if c.SerialNumber.Sign() < 0 {
		serial = "(Negative)" + serial
	}
	body := map[string]any{"version": fmt.Sprintf("v%d", c.Version), "serial_number": serial, "serial_number_str": c.SerialNumber.String(), "signature": sig, "issuer": distinguishedName(c.Issuer), "subject": distinguishedName(c.Subject), "validity": valid, "subject_public_key_info": key, "issuer_unique_id": nil, "subject_unique_id": nil, "extensions": extensions}
	return map[string]any{"tbs_certificate": body, "signature_algorithm": sig, "signature_value": hexOctets(c.Signature)}
}
func decodeDocument(name string, der []byte) (any, error) {
	switch name {
	case "x509-cert":
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return legacyDocument(name, der, err)
		}
		return certificate(c), nil
	case "x509-csr":
		c, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return nil, err
		}
		attrs := requestAttributes(c)
		info := map[string]any{"version": "v1", "subject": distinguishedName(c.Subject), "subject_pk_info": publicInfo(c.PublicKey), "attributes": attrs}
		return map[string]any{"certification_request_info": info, "signature_algorithm": signatureAlgorithm(c.SignatureAlgorithm), "signature": hexOctets(c.Signature)}, nil
	default:
		c, err := x509.ParseRevocationList(der)
		if err != nil {
			return legacyDocument(name, der, err)
		}
		return revocationList(c), nil
	}
}
func revocationList(c *x509.RevocationList) any {
	sig := signatureAlgorithm(c.SignatureAlgorithm)
	extensions := extensionsOf(c.Extensions)
	var revoked []any
	for _, entry := range c.RevokedCertificateEntries {
		item := map[string]any{"user_certificate": entry.SerialNumber, "crl_entry_extensions": extensionsOf(entry.Extensions)}
		dates(item, "revocation_date", entry.RevocationTime)
		revoked = append(revoked, item)
	}
	body := map[string]any{"version": "v2", "signature": sig, "issuer": distinguishedName(c.Issuer), "revoked_certificates": revoked, "crl_extensions": extensions}
	dates(body, "this_update", c.ThisUpdate)
	dates(body, "next_update", c.NextUpdate)
	return map[string]any{"tbs_cert_list": body, "signature_algorithm": sig, "signature": hexOctets(c.Signature)}
}

func matchesPEM(name, label string) bool {
	switch name {
	case "x509-cert":
		return label == "CERTIFICATE" || label == "X509 CERTIFICATE" || label == "TRUSTED CERTIFICATE"
	case "x509-csr":
		return label == "CERTIFICATE REQUEST" || label == "NEW CERTIFICATE REQUEST"
	case "x509-crl":
		return label == "X509 CRL"
	}
	return false
}

// Parse the original DER bytes intact. Trimming whitespace from binary
// input can remove the last byte of a signature.
func documents(name string) Parser {
	return func(ctx context.Context, b []byte, _ Options) (any, error) {
		rows := []any{}
		if len(bytes.TrimSpace(b)) == 0 {
			return rows, nil
		}
		armored := bytes.Contains(b, []byte("-----BEGIN ")) && (len(b) == 0 || b[0] != 0x30)
		for len(b) > 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			der := b
			if armored {
				block, rest := pem.Decode(b)
				if block == nil {
					return nil, errors.New("invalid PEM")
				}
				b = bytes.TrimSpace(rest)
				if !matchesPEM(name, block.Type) {
					continue
				}
				der = block.Bytes
				if block.Type == "TRUSTED CERTIFICATE" {
					var cert asn1.RawValue
					if _, err := asn1.Unmarshal(der, &cert); err == nil {
						der = cert.FullBytes
					}
				}
			} else {
				var document asn1.RawValue
				rest, err := asn1.Unmarshal(b, &document)
				if err != nil {
					return nil, err
				}
				der = document.FullBytes
				b = rest
			}
			if name == "x509-cert" {
				fields := derSequence(der)
				if len(fields) > 0 && fields[len(fields)-1].Tag == asn1.TagSequence {
					for _, raw := range fields {
						item, err := decodeDocument(name, raw.FullBytes)
						if err != nil {
							return nil, err
						}
						rows = append(rows, item)
					}
					continue
				}
			}
			item, err := decodeDocument(name, der)
			if err != nil {
				return nil, err
			}
			rows = append(rows, item)
		}
		if armored && name == "x509-crl" && len(rows) == 0 {
			return nil, errors.New("missing document")
		}
		return rows, nil
	}
}
func requestAttributes(c *x509.CertificateRequest) []any {
	attrs := []any{}
	fields := derSequence(c.RawTBSCertificateRequest)
	if len(fields) < 4 {
		return attrs
	}
	for _, attr := range derFields(fields[3].Bytes) {
		pair := derFields(attr.Bytes)
		if len(pair) != 2 {
			continue
		}
		id := oidName(pair[0])
		name := id
		values := []any{}
		for _, raw := range derFields(pair[1].Bytes) {
			var value any
			switch id {
			case "1.2.840.113549.1.9.14":
				name = "extension_request"
				value = extensionsOf(c.Extensions)
			case "1.3.6.1.4.1.311.13.2.3":
				name = "microsoft_os_version"
				value = string(raw.Bytes)
			case "1.3.6.1.4.1.311.21.20":
				name = "microsoft_request_client_info"
				var info struct {
					ID                     int
					Machine, User, Process string
				}
				if _, err := asn1.Unmarshal(raw.FullBytes, &info); err == nil {
					value = object{"clientid": info.ID, "machinename": info.Machine, "username": info.User, "processname": info.Process}
				}
			case "1.3.6.1.4.1.311.13.2.2":
				name = "microsoft_enrollment_csp_provider"
				var info struct {
					Spec      int
					Name      string
					Signature asn1.BitString
				}
				if _, err := asn1.Unmarshal(raw.FullBytes, &info); err == nil {
					bits := []int{}
					for i := range info.Signature.BitLength {
						bits = append(bits, info.Signature.At(i))
					}
					value = object{"keyspec": info.Spec, "cspname": info.Name, "signature": bits}
				}
			}
			if value == nil {
				value = hexOctets(raw.FullBytes)
			}
			values = append(values, value)
		}
		attrs = append(attrs, object{"type": name, "values": values})
	}
	return attrs
}
