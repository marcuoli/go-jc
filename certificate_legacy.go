package jc

import (
	"crypto/x509"
	"encoding/asn1"
	"math/big"
	"time"
)

// Older captures may contain a signed serial or GeneralizedTime without a
// zone. Decode those fields for reporting only. Never expose the temporary
// decoding representation as a certificate or use it for verification.
func legacyDocument(name string, der []byte, original error) (any, error) {
	outer := derSequence(der)
	if len(outer) != 3 {
		return nil, original
	}
	body := derSequence(outer[0].FullBytes)
	var serial *big.Int
	changed := false
	if name == "x509-cert" {
		index := 0
		if len(body) > 0 && body[0].Class == 2 {
			index++
		}
		if len(body) <= index+3 {
			return nil, original
		}
		if _, err := asn1.Unmarshal(body[index].FullBytes, &serial); err != nil {
			return nil, original
		}
		if serial.Sign() < 0 {
			body[index].FullBytes, _ = asn1.Marshal(new(big.Int).Abs(serial))
			changed = true
		}
		times := derSequence(body[index+3].FullBytes)
		if len(times) != 2 {
			return nil, original
		}
		if explicitUTC(times) {
			body[index+3].FullBytes = encodeSequence(times)
			changed = true
		}
	} else {
		changed = explicitUTC(body)
		for i, field := range body {
			if i < 4 || field.Class != 0 || field.Tag != asn1.TagSequence {
				continue
			}
			entries := derFields(field.Bytes)
			for j, entry := range entries {
				fields := derFields(entry.Bytes)
				if explicitUTC(fields) {
					entries[j].FullBytes = encodeSequence(fields)
					changed = true
				}
			}
			body[i].FullBytes = encodeSequence(entries)
		}
	}
	if !changed {
		return nil, original
	}
	outer[0].FullBytes = encodeSequence(body)
	data := encodeSequence(outer)
	if name == "x509-cert" {
		c, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, original
		}
		c.SerialNumber = serial
		return certificate(c), nil
	}
	c, err := x509.ParseRevocationList(data)
	if err != nil {
		return nil, original
	}
	return revocationList(c), nil
}

func encodeSequence(values []derValue) []byte {
	var contents []byte
	for _, v := range values {
		contents = append(contents, v.FullBytes...)
	}
	out, _ := asn1.Marshal(derValue{Tag: asn1.TagSequence, IsCompound: true, Bytes: contents})
	return out
}

func explicitUTC(fields []derValue) bool {
	changed := false
	for i, f := range fields {
		if f.Class != 0 || f.Tag != asn1.TagGeneralizedTime {
			continue
		}
		if t, err := time.Parse("20060102150405", string(f.Bytes)); err == nil {
			fields[i].FullBytes, _ = asn1.MarshalWithParams(t, "generalized")
			changed = true
		}
	}
	return changed
}
