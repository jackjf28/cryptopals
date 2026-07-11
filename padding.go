package cryptopals

import (
	"bytes"
	"errors"
)

func pkcs7Padding(input []byte, blockLength int) ([]byte, error) {
	var paddingBytes []byte
	paddingByteCount := blockLength - (len(input) % blockLength)
	dst := make([]byte, 0, len(input)+paddingByteCount)

	if len(input)%blockLength == 0 {
		paddingBytes = bytes.Repeat([]byte{byte(blockLength)}, blockLength)
	} else {
		paddingBytes = bytes.Repeat([]byte{byte(paddingByteCount)}, paddingByteCount)
	}

	dst = append(dst, input...)
	dst = append(dst, paddingBytes...)

	return dst, nil
}

func stripPkcs7Padding(input []byte) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New("empty input")
	}

	paddingByteCount := int(input[len(input)-1])
	if paddingByteCount == 0 || paddingByteCount > 16 || paddingByteCount > len(input) {
		return nil, errors.New("invalid padding")
	}

	// verify all padding bytes are the same
	for _, b := range input[len(input)-paddingByteCount:] {
		if int(b) != paddingByteCount {
			return nil, errors.New("invalid padding bytes")
		}
	}
	return input[:len(input)-paddingByteCount], nil
}
