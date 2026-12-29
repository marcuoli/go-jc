package jc

import (
	"crypto/x509/pkix"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// Parse extension payloads for display. Certificate verification remains
// separate from extracting fields in an offline capture.
type derValue = asn1.RawValue

func derFields(data []byte) []derValue {
	var fields []derValue
	for len(data) > 0 {
		var field derValue
		rest, err := asn1.Unmarshal(data, &field)
		if err != nil {
			return nil
		}
		fields = append(fields, field)
		data = rest
	}
	return fields
}
func derSequence(data []byte) []derValue {
	var v derValue
	if _, err := asn1.Unmarshal(data, &v); err != nil {
		return nil
	}
	return derFields(v.Bytes)
}
func oidName(v derValue) string {
	var id asn1.ObjectIdentifier
	if v.Class == 2 {
		v.Class = 0
		v.Tag = asn1.TagOID
		v.FullBytes = nil
		v.FullBytes, _ = asn1.Marshal(v)
	}
	if _, err := asn1.Unmarshal(v.FullBytes, &id); err != nil {
		return ""
	}
	return id.String()
}

func generalName(v derValue) (string, any) {
	switch v.Tag {
	case 0:
		f := derFields(v.Bytes)
		if len(f) == 2 {
			var value any
			if _, err := asn1.Unmarshal(f[1].Bytes, &value); err == nil {
				return "other_name", object{"type_id": oidName(f[0]), "value": value}
			}
		}
	case 1:
		var addr strings.Builder
		for b := v.Bytes; len(b) > 0; {
			r, size := utf8.DecodeRune(b)
			if r == utf8.RuneError && size == 1 {
				fmt.Fprintf(&addr, "\\x%02x", b[0])
			} else {
				addr.WriteRune(r)
			}
			b = b[size:]
		}
		return "rfc822_name", addr.String()
	case 2:
		return "dns_name", string(v.Bytes)
	case 4:
		var names pkix.RDNSequence
		if _, err := asn1.Unmarshal(v.Bytes, &names); err == nil {
			var name pkix.Name
			name.FillFromRDNSequence(&names)
			return "directory_name", distinguishedName(name)
		}
	case 6:
		return "uniform_resource_identifier", string(v.Bytes)
	case 7:
		n := len(v.Bytes)
		if n == 8 || n == 32 {
			return "ip_address", (&net.IPNet{IP: v.Bytes[:n/2], Mask: v.Bytes[n/2:]}).String()
		}
		return "ip_address", net.IP(v.Bytes).String()
	case 8:
		return "registered_id", oidName(v)
	}
	return "unknown", hexOctets(v.Bytes)
}
func addNames(row object, key string, fields []derValue) {
	values, details := []any{}, []any{}
	for _, f := range fields {
		kind, value := generalName(f)
		values = append(values, value)
		details = append(details, object{"type": kind, "value": value})
	}
	row[key] = values
	row[key+"_general_names"] = details
}

func distribution(fields []derValue, issuing bool) object {
	row := object{"distribution_point": nil}
	if issuing {
		row["only_contains_user_certs"] = false
		row["only_contains_ca_certs"] = false
		row["only_some_reasons"] = nil
		row["indirect_crl"] = false
		row["only_contains_attribute_certs"] = false
	} else {
		row["crl_issuer"] = nil
		row["reasons"] = nil
	}
	for _, v := range fields {
		if v.Tag == 0 {
			addNames(row, "distribution_point", derSequence(v.Bytes))
			continue
		}
		if !issuing && v.Tag == 2 {
			addNames(row, "crl_issuer", derFields(v.Bytes))
			continue
		}
		if issuing && len(v.Bytes) == 1 {
			if key := map[int]string{1: "only_contains_user_certs", 2: "only_contains_ca_certs", 4: "indirect_crl", 5: "only_contains_attribute_certs"}[v.Tag]; key != "" {
				row[key] = v.Bytes[0] != 0
			}
		}
	}
	return row
}

func extension(e pkix.Extension) object {
	id := e.Id.String()
	name := map[string]string{
		"2.16.840.1.113730.1.1":   "netscape_certificate_type",
		"2.5.29.14":               "key_identifier",
		"2.5.29.15":               "key_usage",
		"2.5.29.17":               "subject_alt_name",
		"2.5.29.18":               "issuer_alt_name",
		"2.5.29.19":               "basic_constraints",
		"2.5.29.20":               "crl_number",
		"2.5.29.21":               "crl_reason",
		"2.5.29.24":               "invalidity_date",
		"2.5.29.28":               "issuing_distribution_point",
		"2.5.29.29":               "certificate_issuer",
		"2.5.29.30":               "name_constraints",
		"2.5.29.31":               "crl_distribution_points",
		"2.5.29.32":               "certificate_policies",
		"2.5.29.35":               "authority_key_identifier",
		"2.5.29.37":               "extended_key_usage",
		"2.5.29.46":               "freshest_crl",
		"1.3.6.1.5.5.7.1.1":       "authority_information_access",
		"1.3.6.1.5.5.7.1.11":      "subject_information_access",
		"1.3.6.1.4.1.11129.2.4.2": "signed_certificate_timestamp_list",
	}[id]
	if name == "" {
		return ext(id, e.Critical, hexOctets(e.Value))
	}
	row := ext(name, e.Critical, hexOctets(e.Value))
	var value any
	fields := derSequence(e.Value)
	switch name {
	case "key_identifier", "signed_certificate_timestamp_list":
		var payload []byte
		if _, err := asn1.Unmarshal(e.Value, &payload); err == nil {
			value = hexOctets(payload)
		}
	case "crl_number":
		var n *big.Int
		if _, err := asn1.Unmarshal(e.Value, &n); err == nil {
			value = n
		}
	case "crl_reason":
		var reason asn1.Enumerated
		if _, err := asn1.Unmarshal(e.Value, &reason); err == nil {
			value = map[asn1.Enumerated]string{0: "unspecified", 1: "key_compromise", 2: "ca_compromise", 3: "affiliation_changed", 4: "superseded", 5: "cessation_of_operation", 6: "certificate_hold", 8: "remove_from_crl", 9: "privilege_withdrawn", 10: "aa_compromise"}[reason]
		}
	case "invalidity_date":
		var t time.Time
		if _, err := asn1.Unmarshal(e.Value, &t); err != nil {
			if f := derFields(e.Value); len(f) == 1 && explicitUTC(f) {
				_, _ = asn1.Unmarshal(f[0].FullBytes, &t)
			}
		}
		if !t.IsZero() {
			dates(row, "extn_value", t)
		}
	case "basic_constraints":
		var info struct {
			CA    bool `asn1:"optional"`
			Limit int  `asn1:"optional,default:-1"`
		}
		if _, err := asn1.Unmarshal(e.Value, &info); err == nil {
			v := object{"ca": info.CA, "path_len_constraint": nil}
			if info.Limit >= 0 {
				v["path_len_constraint"] = info.Limit
			}
			value = v
		}
	case "key_usage", "netscape_certificate_type":
		var bits asn1.BitString
		if _, err := asn1.Unmarshal(e.Value, &bits); err == nil {
			usage := []string{}
			names := []string{"digital_signature", "non_repudiation", "key_encipherment", "data_encipherment", "key_agreement", "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"}
			if name == "netscape_certificate_type" {
				names = []string{"ssl_client", "ssl_server", "email", "object_signing", "reserved", "ssl_ca", "email_ca", "object_signing_ca"}
			}
			for i, key := range names {
				if bits.At(i) == 1 {
					usage = append(usage, key)
				}
			}
			slices.Sort(usage)
			value = usage
		}
	case "extended_key_usage":
		var names []string
		for _, v := range fields {
			oid := oidName(v)
			if alias := map[string]string{"1.3.6.1.5.5.7.3.1": "server_auth",
				"1.3.6.1.5.5.7.3.2": "client_auth",
				"1.3.6.1.5.5.7.3.3": "code_signing",
				"1.3.6.1.5.5.7.3.4": "email_protection"}[oid]; alias != "" {
				oid = alias
			}
			names = append(names, oid)
		}
		value = names
	case "authority_key_identifier":
		v := object{"key_identifier": nil, "authority_cert_issuer": nil, "authority_cert_serial_number": nil}
		for _, field := range fields {
			switch field.Tag {
			case 0:
				v["key_identifier"] = hexOctets(field.Bytes)
			case 1:
				addNames(v, "authority_cert_issuer", derFields(field.Bytes))
			case 2:
				v["authority_cert_serial_number"] = new(big.Int).SetBytes(field.Bytes)
			}
		}
		value = v
	case "issuer_alt_name", "subject_alt_name", "certificate_issuer":
		addNames(row, "extn_value", fields)
	case "authority_information_access", "subject_information_access":
		items := []any{}
		for _, field := range fields {
			pair := derFields(field.Bytes)
			if len(pair) != 2 {
				continue
			}
			kind, location := generalName(pair[1])
			oid := oidName(pair[0])
			method := map[string]string{"1.3.6.1.5.5.7.48.1": "ocsp",
				"1.3.6.1.5.5.7.48.2": "ca_issuers",
				"1.3.6.1.5.5.7.48.5": "ca_repository"}[oid]
			if method == "" {
				method = oid
			}
			items = append(items, object{"access_method": method, "access_location": location, "access_location_type": kind})
		}
		value = items
	case "issuing_distribution_point":
		value = distribution(fields, true)
	case "crl_distribution_points", "freshest_crl":
		var points []object
		for _, field := range fields {
			points = append(points, distribution(derFields(field.Bytes), false))
		}
		value = points
	case "name_constraints":
		v := object{"permitted_subtrees": nil, "excluded_subtrees": nil}
		for _, field := range fields {
			var trees []object
			for _, tree := range derFields(field.Bytes) {
				f := derFields(tree.Bytes)
				if len(f) == 0 {
					continue
				}
				kind, base := generalName(f[0])
				trees = append(trees, object{"base_type": kind, "base": base, "minimum": 0, "maximum": nil})
			}
			if field.Tag == 0 {
				v["permitted_subtrees"] = trees
			} else {
				v["excluded_subtrees"] = trees
			}
		}
		value = v
	case "certificate_policies":
		var policies []object
		for _, field := range fields {
			f := derFields(field.Bytes)
			if len(f) == 0 {
				continue
			}
			var qualifiers []object
			if len(f) > 1 {
				for _, q := range derFields(f[1].Bytes) {
					pair := derFields(q.Bytes)
					if len(pair) != 2 {
						continue
					}
					oid := oidName(pair[0])
					if oid == "1.3.6.1.5.5.7.2.1" {
						oid = "certification_practice_statement"
					}
					qualifiers = append(qualifiers, object{"policy_qualifier_id": oid, "qualifier": string(pair[1].Bytes)})
				}
			}
			policies = append(policies, object{"policy_identifier": oidName(f[0]), "policy_qualifiers": qualifiers})
		}
		value = policies
	}
	if value != nil {
		row["extn_value"] = value
	}
	return row
}

func extensionsOf(exts []pkix.Extension) []object {
	var result []object
	for _, e := range exts {
		result = append(result, extension(e))
	}
	return result
}
