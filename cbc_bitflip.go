package cryptopals

import (
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	DataPrefix = "comment1=cooking%20MCs;userdata="
	DataSuffix = ";comment2=%20like%20a%20pound%20of%20bacon"
	BlockSize  = 16
	C16_key    = "282c687dcb04d07b8750435c98a1e805"
)

func flipBit(data []byte, byteOffset, bitIndex int) {
	data[byteOffset] ^= byte((1 << 7) >> bitIndex)
}

func cbcBitFlipEncrypt(input string) ([]byte, []byte, error) {
	var builder strings.Builder
	sanitizedInput := strings.ReplaceAll(input, ";", "_")
	sanitizedInput = strings.ReplaceAll(sanitizedInput, "=", "_")
	builder.WriteString(DataPrefix)
	builder.WriteString(sanitizedInput)
	builder.WriteString(DataSuffix)
	payload := []byte(builder.String())
	paddedPayload, err := pkcs7Padding(payload, BlockSize)
	if err != nil {
		return nil, nil, err
	}
	iv := generateBytes(16)
	bKey, err := hex.DecodeString(C16_key)
	if err != nil {
		return nil, nil, err
	}
	encrypted, err := aesCBCModeEncrypt(paddedPayload, bKey, iv)
	if err != nil {
		return nil, nil, err
	}
	return encrypted, iv, nil
}

func cbcBitFlipDecrypt(input []byte, iv []byte) ([]byte, error) {
	bKey, err := hex.DecodeString(C16_key)
	if err != nil {
		return nil, err
	}
	decrypted, err := aesCBCModeDecrypt(input, bKey, iv)
	if err != nil {
		return nil, err
	}
	strippedDecrypted, err := stripPkcs7Padding(decrypted)
	if err != nil {
		return nil, err
	}
	return strippedDecrypted, nil
}

func cbcBitFlipValidateAdmin(input []byte, iv []byte) (bool, error) {
	plaintext, err := cbcBitFlipDecrypt(input, iv)
	if err != nil {
		return false, err
	}
	for _, s := range strings.Split(string(plaintext), ";") {
		if key, value, ok := strings.Cut(s, "="); !ok {
			return false, fmt.Errorf("key value pair couldn't be parsed: %v", s)
		} else if key == "admin" && value == "true" {
			return true, nil
		}
	}
	return false, nil
}
