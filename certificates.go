package jc

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"slices"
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
	if n.CommonName != "" {
		result["common_name"] = n.CommonName
	}
	if n.SerialNumber != "" {
		result["serial_number"] = n.SerialNumber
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
		name = right + "_" + left
	}
	return algorithm(name, nil)
}
func publicInfo(key any) map[string]any {
	info := map[string]any{}
	switch k := key.(type) {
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
func authority(b []byte) map[string]any {
	return map[string]any{"key_identifier": hexOctets(b), "authority_cert_issuer": nil, "authority_cert_serial_number": nil}
}
func certificate(c *x509.Certificate) any {
	sig := signatureAlgorithm(c.SignatureAlgorithm)
	valid := map[string]any{}
	dates(valid, "not_before", c.NotBefore)
	dates(valid, "not_after", c.NotAfter)
	extensions := []any{}
	for _, e := range c.Extensions {
		id := e.Id.String()
		var value any = hexOctets(e.Value)
		switch id {
		case "2.5.29.15":
			id = "key_usage"
			usage := []string{}
			for i, key := range []string{"digital_signature", "non_repudiation", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"} {
				if c.KeyUsage&(1<<i) != 0 {
					usage = append(usage, key)
				}
			}
			slices.Sort(usage)
			value = usage
		case "2.5.29.19":
			id = "basic_constraints"
			var limit any
			if c.MaxPathLen >= 0 {
				limit = c.MaxPathLen
			}
			value = map[string]any{"ca": c.IsCA, "path_len_constraint": limit}
		case "2.5.29.14":
			id = "key_identifier"
			value = hexOctets(c.SubjectKeyId)
		case "2.5.29.35":
			id = "authority_key_identifier"
			value = authority(c.AuthorityKeyId)
		}
		extensions = append(extensions, ext(id, e.Critical, value))
	}
	body := map[string]any{"version": fmt.Sprintf("v%d", c.Version), "serial_number": hexOctets(c.SerialNumber.Bytes()), "serial_number_str": c.SerialNumber.String(), "signature": sig, "issuer": distinguishedName(c.Issuer), "subject": distinguishedName(c.Subject), "validity": valid, "subject_public_key_info": publicInfo(c.PublicKey), "issuer_unique_id": nil, "subject_unique_id": nil, "extensions": extensions}
	return map[string]any{"tbs_certificate": body, "signature_algorithm": sig, "signature_value": hexOctets(c.Signature)}
}
func decodeDocument(name string, der []byte) (any, error) {
	switch name {
	case "x509-cert":
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, err
		}
		return certificate(c), nil
	case "x509-csr":
		c, err := x509.ParseCertificateRequest(der)
		if err != nil {
			return nil, err
		}
		attrs := []any{}
		for _, a := range c.Attributes {
			attrs = append(attrs, a)
		}
		info := map[string]any{"version": "v1", "subject": distinguishedName(c.Subject), "subject_pk_info": publicInfo(c.PublicKey), "attributes": attrs}
		return map[string]any{"certification_request_info": info, "signature_algorithm": signatureAlgorithm(c.SignatureAlgorithm), "signature": hexOctets(c.Signature)}, nil
	default:
		c, err := x509.ParseRevocationList(der)
		if err != nil {
			return nil, err
		}
		sig := signatureAlgorithm(c.SignatureAlgorithm)
		extensions := []any{}
		for _, e := range c.Extensions {
			switch e.Id.String() {
			case "2.5.29.35":
				extensions = append(extensions, ext("authority_key_identifier", e.Critical, authority(c.AuthorityKeyId)))
			case "2.5.29.20":
				extensions = append(extensions, ext("crl_number", e.Critical, c.Number))
			default:
				extensions = append(extensions, ext(e.Id.String(), e.Critical, hexOctets(e.Value)))
			}
		}
		var revoked []any
		for _, entry := range c.RevokedCertificateEntries {
			item := map[string]any{"user_certificate": hexOctets(entry.SerialNumber.Bytes()), "user_certificate_str": entry.SerialNumber.String(), "crl_entry_extensions": entry.Extensions}
			dates(item, "revocation_date", entry.RevocationTime)
			revoked = append(revoked, item)
		}
		body := map[string]any{"version": "v2", "signature": sig, "issuer": distinguishedName(c.Issuer), "revoked_certificates": revoked, "crl_extensions": extensions}
		dates(body, "this_update", c.ThisUpdate)
		dates(body, "next_update", c.NextUpdate)
		return map[string]any{"tbs_cert_list": body, "signature_algorithm": sig, "signature": hexOctets(c.Signature)}, nil
	}
}

// Parse the original DER bytes intact. Trimming whitespace from binary
// input can remove the last byte of a signature.
func documents(name string) Parser {
	return func(ctx context.Context, b []byte, _ Options) (any, error) {
		rows := []any{}
		armored := bytes.HasPrefix(bytes.TrimSpace(b), []byte("-----BEGIN"))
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
				der = block.Bytes
				b = bytes.TrimSpace(rest)
			} else {
				b = nil
			}
			item, err := decodeDocument(name, der)
			if err != nil {
				return nil, err
			}
			rows = append(rows, item)
		}
		return rows, nil
	}
}
