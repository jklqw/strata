package home

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const maxSegmentBytes = 255

// IsTempName reports whether a filename matches the daemon's atomic upload staging prefix.
func IsTempName(name string) bool {
	return strings.HasPrefix(name, TempPrefix)
}

// ValidateRelativePath validates and splits a sandbox-relative home path without touching disk.
// Paths must not contain NUL bytes, leading/trailing/empty slashes, '.', '..', or staging temp names.
func ValidateRelativePath(raw string, allowEmpty bool, maxDepth int) ([]string, string, error) {
	if maxDepth <= 0 {
		maxDepth = DefaultMaxDepth
	}
	if strings.ContainsRune(raw, '\x00') {
		return nil, "", fmt.Errorf("%w: NUL byte in path", ErrInvalidPath)
	}
	if raw == "" {
		if allowEmpty {
			return nil, "", nil
		}
		return nil, "", fmt.Errorf("%w: path is required", ErrInvalidPath)
	}
	if strings.HasPrefix(raw, "/") {
		return nil, "", fmt.Errorf("%w: absolute paths are forbidden", ErrInvalidPath)
	}
	if strings.HasSuffix(raw, "/") {
		return nil, "", fmt.Errorf("%w: trailing slash is not allowed", ErrInvalidPath)
	}

	parts := strings.Split(raw, "/")
	if len(parts) > maxDepth {
		return nil, "", fmt.Errorf("%w: path depth %d exceeds maximum %d", ErrPayloadTooLarge, len(parts), maxDepth)
	}
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return nil, "", fmt.Errorf("%w: invalid path segment %q", ErrInvalidPath, seg)
		}
		if len(seg) > maxSegmentBytes {
			return nil, "", fmt.Errorf("%w: segment exceeds %d bytes", ErrInvalidPath, maxSegmentBytes)
		}
		if IsTempName(seg) {
			return nil, "", fmt.Errorf("%w: reserved staging name prefix", ErrInvalidPath)
		}
	}
	return parts, strings.Join(parts, "/"), nil
}

// NormalizePrefix validates an optional tree prefix query parameter, tolerating an optional leading or trailing slash.
func NormalizePrefix(raw string, maxDepth int) ([]string, string, error) {
	trimmed := strings.TrimPrefix(raw, "/")
	if trimmed != "" {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	return ValidateRelativePath(trimmed, true, maxDepth)
}

// EncodeCursor encodes a relative path into an opaque base64url cursor token.
func EncodeCursor(relPath string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(relPath))
}

// DecodeCursor validates and decodes a cursor token produced by EncodeCursor.
func DecodeCursor(cursor string, maxDepth int) ([]string, error) {
	if cursor == "" {
		return nil, nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return nil, fmt.Errorf("%w: malformed cursor", ErrInvalidPath)
	}
	segs, _, err := ValidateRelativePath(string(raw), false, maxDepth)
	if err != nil {
		if errors.Is(err, ErrPayloadTooLarge) {
			return nil, fmt.Errorf("%w: cursor depth invalid", ErrInvalidPath)
		}
		return nil, fmt.Errorf("%w: invalid cursor path", ErrInvalidPath)
	}
	return segs, nil
}

// ParseMode parses an octal permission mode (0..0777), stripping special setuid/setgid/sticky bits.
func ParseMode(raw string) (uint32, bool, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false, nil
	}
	val, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		return 0, false, fmt.Errorf("%w: invalid octal mode %q", ErrInvalidPath, raw)
	}
	if val > 0o777 {
		return 0, false, fmt.Errorf("%w: mode %q must be between 0000 and 0777", ErrInvalidPath, raw)
	}
	return uint32(val), true, nil
}

// ParseByteRange parses a single HTTP bytes Range header against totalSize.
func ParseByteRange(header string, totalSize int64) (start, length int64, hasRange bool, err error) {
	h := strings.TrimSpace(header)
	if h == "" {
		return 0, totalSize, false, nil
	}
	if !strings.HasPrefix(strings.ToLower(h), "bytes=") {
		return 0, 0, true, fmt.Errorf("%w: unsupported range unit", ErrInvalidRange)
	}
	spec := strings.TrimSpace(h[len("bytes="):])
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, true, fmt.Errorf("%w: multiple or empty byte ranges are not supported", ErrInvalidRange)
	}
	left, right, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, true, fmt.Errorf("%w: missing dash", ErrInvalidRange)
	}
	left = strings.TrimSpace(left)
	right = strings.TrimSpace(right)
	if left == "" && right == "" {
		return 0, 0, true, fmt.Errorf("%w: empty range bounds", ErrInvalidRange)
	}
	if totalSize == 0 {
		return 0, 0, true, fmt.Errorf("%w: empty file", ErrInvalidRange)
	}

	if left == "" {
		suffixLen, parseErr := strconv.ParseInt(right, 10, 64)
		if parseErr != nil || suffixLen <= 0 {
			return 0, 0, true, fmt.Errorf("%w: invalid suffix length", ErrInvalidRange)
		}
		if suffixLen > totalSize {
			suffixLen = totalSize
		}
		return totalSize - suffixLen, suffixLen, true, nil
	}

	sVal, parseErr := strconv.ParseInt(left, 10, 64)
	if parseErr != nil || sVal < 0 || sVal >= totalSize {
		return 0, 0, true, fmt.Errorf("%w: start offset out of bounds", ErrInvalidRange)
	}
	if right == "" {
		return sVal, totalSize - sVal, true, nil
	}
	eVal, parseErr := strconv.ParseInt(right, 10, 64)
	if parseErr != nil || eVal < sVal {
		return 0, 0, true, fmt.Errorf("%w: invalid end offset", ErrInvalidRange)
	}
	if eVal >= totalSize {
		eVal = totalSize - 1
	}
	return sVal, eVal - sVal + 1, true, nil
}
