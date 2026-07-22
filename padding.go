package cryptopals

import (
	"bytes"
	"errors"
)

var (
	ErrEmptyInput                = errors.New("empty input")
	ErrInvalidPkcs7PaddingCount  = errors.New("invalid padding count")
	ErrPkcs7PaddingBytesMismatch = errors.New("invalid padding bytes")
)

func pkcs7Padding(input []byte, blockSize int) ([]byte, error) {
	var paddingBytes []byte
	paddingByteCount := blockSize - (len(input) % blockSize)
	dst := make([]byte, 0, len(input)+paddingByteCount)

	if len(input)%blockSize == 0 {
		paddingBytes = bytes.Repeat([]byte{byte(blockSize)}, blockSize)
	} else {
		paddingBytes = bytes.Repeat([]byte{byte(paddingByteCount)}, paddingByteCount)
	}

	dst = append(dst, input...)
	dst = append(dst, paddingBytes...)

	return dst, nil
}

func stripPkcs7Padding(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, ErrEmptyInput
	}

	paddingByteCount := int(input[len(input)-1])
	if paddingByteCount == 0 || paddingByteCount > 16 || paddingByteCount > len(input) {
		return nil, ErrInvalidPkcs7PaddingCount
	}

	// verify all padding bytes are the same
	for _, b := range input[len(input)-paddingByteCount:] {
		if int(b) != paddingByteCount {
			return nil, ErrPkcs7PaddingBytesMismatch
		}
	}
	return input[:len(input)-paddingByteCount], nil
}
