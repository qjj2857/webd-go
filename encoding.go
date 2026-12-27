package main

import (
	"bytes"
	"strings"
	"unicode/utf8"

	"golang.org/x/text/encoding"
	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/encoding/traditionalchinese"
	"golang.org/x/text/encoding/unicode"
)

// normEnc normalizes an encoding name; empty means unsupported.
func normEnc(name string) string {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "utf8", "utf-8":
		return "utf-8"
	case "utf-8-bom", "utf8-bom", "utf-8-sig":
		return "utf-8-bom"
	case "gbk", "gb2312", "cp936":
		return "gbk"
	case "gb18030", "gb18030-2000":
		return "gb18030"
	case "utf-16le", "utf16le", "utf-16":
		return "utf-16le"
	case "utf-16be", "utf16be":
		return "utf-16be"
	case "big5", "big5-hkscs":
		return "big5"
	}
	return ""
}

// decodeText converts raw file bytes to UTF-8 text. enc="" means auto-detect.
// It returns the text, the canonical encoding name, and whether decoding worked.
func decodeText(data []byte, enc string) (string, string, bool) {
	if enc == "" {
		switch {
		case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
			enc = "utf-8-bom"
		case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
			enc = "utf-16le"
		case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
			enc = "utf-16be"
		case utf8.Valid(data):
			enc = "utf-8"
		default:
			// x/text decoders replace undecodable bytes with U+FFFD instead of
			// returning an error, so the GBK probe always succeeds. Fall back to
			// GB18030 (which handles 4-byte sequences) when GBK leaves U+FFFD.
			enc = "gbk"
			if out, err := simplifiedchinese.GBK.NewDecoder().Bytes(data); err != nil || bytes.ContainsRune(out, utf8.RuneError) {
				if out2, err2 := simplifiedchinese.GB18030.NewDecoder().Bytes(data); err2 == nil && !bytes.ContainsRune(out2, utf8.RuneError) {
					enc = "gb18030"
				}
			}
		}
	}
	enc = normEnc(enc)
	if enc == "" {
		return "", "", false
	}
	b := data
	switch enc {
	case "utf-8", "utf-8-bom":
		b = bytes.TrimPrefix(b, []byte{0xEF, 0xBB, 0xBF})
		if !utf8.Valid(b) {
			return "", enc, false
		}
		return string(b), enc, true
	case "utf-16le":
		b = bytes.TrimPrefix(b, []byte{0xFF, 0xFE})
	case "utf-16be":
		b = bytes.TrimPrefix(b, []byte{0xFE, 0xFF})
	}
	var dec *encoding.Decoder
	switch enc {
	case "utf-16le":
		dec = unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewDecoder()
	case "utf-16be":
		dec = unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewDecoder()
	case "gbk":
		dec = simplifiedchinese.GBK.NewDecoder()
	case "gb18030":
		dec = simplifiedchinese.GB18030.NewDecoder()
	case "big5":
		dec = traditionalchinese.Big5.NewDecoder()
	}
	out, err := dec.Bytes(b)
	if err != nil {
		return "", enc, false
	}
	return string(out), enc, true
}

// encodeText converts UTF-8 text (from the editor) to the target encoding.
// It returns the bytes, canonical encoding name, whether the target encoding
// cannot represent some characters (lossy), and whether the encoding is
// supported. Lossy conversions are reported instead of silently writing '?'.
func encodeText(s, enc string) ([]byte, string, bool, bool) {
	enc = normEnc(enc)
	if enc == "" {
		return nil, "", false, false
	}
	in := []byte(s)
	switch enc {
	case "utf-8":
		return in, enc, false, true
	case "utf-8-bom":
		return append([]byte{0xEF, 0xBB, 0xBF}, in...), enc, false, true
	case "utf-16le":
		out, err := unicode.UTF16(unicode.LittleEndian, unicode.IgnoreBOM).NewEncoder().Bytes(in)
		if err != nil {
			return nil, enc, true, true
		}
		return append([]byte{0xFF, 0xFE}, out...), enc, false, true
	case "utf-16be":
		out, err := unicode.UTF16(unicode.BigEndian, unicode.IgnoreBOM).NewEncoder().Bytes(in)
		if err != nil {
			return nil, enc, true, true
		}
		return append([]byte{0xFE, 0xFF}, out...), enc, false, true
	}
	var e encoding.Encoding
	switch enc {
	case "gbk":
		e = simplifiedchinese.GBK
	case "gb18030":
		e = simplifiedchinese.GB18030
	case "big5":
		e = traditionalchinese.Big5
	}
	out, err := e.NewEncoder().Bytes(in)
	if err != nil {
		// Unsupported runes: report as lossy rather than replacing with '?'.
		return nil, enc, true, true
	}
	return out, enc, false, true
}
