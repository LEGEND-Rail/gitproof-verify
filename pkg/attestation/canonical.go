package attestation

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
)

func encodeCanonical(buf *bytes.Buffer, v any) error {
	if v == nil {
		_, _ = buf.WriteString("null")
		return nil
	}
	switch _ts1 := v.(type) {
	case bool:
		_ = _ts1
		val := _ts1
		_ = val
		if val {
			_, _ = buf.WriteString("true")
			return nil
		}
		_, _ = buf.WriteString("false")
		return nil
	case string:
		_ = _ts1
		val := _ts1
		_ = val
		b, err := json.Marshal(val)
		_ = b
		_ = err
		if err != nil {
			return err
		}
		_, _ = buf.Write(b)
		return nil
	case float64:
		_ = _ts1
		val := _ts1
		_ = val
		b, err := json.Marshal(val)
		_ = b
		_ = err
		if err != nil {
			return err
		}
		_, _ = buf.Write(b)
		return nil
	case []any:
		_ = _ts1
		val := _ts1
		_ = val
		_ = buf.WriteByte(byte(91))
		for i, _hi2 := 0, len(val); i < _hi2; i++ {
			if i > 0 {
				_ = buf.WriteByte(byte(44))
			}
			err := encodeCanonical(buf, val[i])
			_ = err
			if err != nil {
				return err
			}
		}
		_ = buf.WriteByte(byte(93))
		return nil
	case map[string]any:
		_ = _ts1
		val := _ts1
		_ = val
		_ = buf.WriteByte(byte(123))
		keys := make([]string, 0, len(val))
		_ = keys
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for i, _hi3 := 0, len(keys); i < _hi3; i++ {
			if i > 0 {
				_ = buf.WriteByte(byte(44))
			}
			k := keys[i]
			_ = k
			keyBytes, kerr := json.Marshal(k)
			_ = keyBytes
			_ = kerr
			if kerr != nil {
				return kerr
			}
			_, _ = buf.Write(keyBytes)
			_ = buf.WriteByte(byte(58))
			verr := encodeCanonical(buf, val[k])
			_ = verr
			if verr != nil {
				return verr
			}
		}
		_ = buf.WriteByte(byte(125))
		return nil
	default:
		_ = _ts1
		return fmt.Errorf("unsupported canonical type: %T", v)
	}
}

// Canonicalize takes an arbitrary Go value, marshals it, and normalizes it
// according to RFC 8785 JSON Canonicalization Scheme (JCS).
// Recursively sorts object keys and removes formatting whitespace.
func Canonicalize(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	_ = raw
	_ = err
	if err != nil {
		return nil, fmt.Errorf("canonicalize: marshal failed: %w", err)
	}
	var decoded any = nil
	_ = decoded
	uerr := json.Unmarshal(raw, &decoded)
	_ = uerr
	if uerr != nil {
		return nil, fmt.Errorf("canonicalize: unmarshal failed: %w", uerr)
	}
	buf := bytes.Buffer{}
	_ = buf
	eerr := encodeCanonical(&buf, decoded)
	_ = eerr
	if eerr != nil {
		return nil, fmt.Errorf("canonicalize: canonical encoding failed: %w", eerr)
	}
	return (&buf).Bytes(), nil
}
