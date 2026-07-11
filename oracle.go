package cryptopals

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

type CipherMode int

const (
	ECB CipherMode = iota
	CBC
)

type EncryptionResult struct {
	encrypted []byte
	mode      CipherMode
}

func encryptionOracle(input []byte) (*EncryptionResult, error) {
	blockSize := 16
	key := generateBytes(blockSize)
	r, err := rand.Int(rand.Reader, big.NewInt(2))
	if err != nil {
		return nil, fmt.Errorf("error generating random int: %v", err)
	}
	wrappedInput, err := wrapInBytes(input)
	if err != nil {
		return nil, fmt.Errorf("error wrapping input: %v", err)
	}
	wrappedPaddedInput, err := pkcs7Padding(wrappedInput, blockSize)
	if err != nil {
		return nil, fmt.Errorf("error padding input: %v", err)
	}
	var encryptedInput []byte
	switch CipherMode(r.Int64()) {
	case ECB:
		encryptedInput, err = aesECBModeEncrypt(key, wrappedPaddedInput, nil)
		if err != nil {
			return nil, fmt.Errorf("error encrypting in ecb mode: %v", err)
		}
	case CBC:
		encryptedInput, err = aesCBCModeEncrypt(wrappedPaddedInput, key, generateBytes(16))
		if err != nil {
			return nil, fmt.Errorf("error encrypting in cbc mode: %v", err)
		}
	default:
		return nil, fmt.Errorf("unexpected case: %v", r.Int64())
	}
	result := &EncryptionResult{
		encrypted: encryptedInput,
		mode:      CipherMode(r.Int64()),
	}
	return result, nil
}

func wrapInBytes(input []byte) ([]byte, error) {
	prefix, err := rand.Int(rand.Reader, big.NewInt(6))
	if err != nil {
		return nil, fmt.Errorf("error generating random int: %v", err)
	}
	suffix, err := rand.Int(rand.Reader, big.NewInt(6))
	if err != nil {
		return nil, fmt.Errorf("error generating random int: %v", err)
	}
	pBs := bytes.Repeat([]byte{0x00}, int(prefix.Int64())+5)
	sBs := bytes.Repeat([]byte{0x00}, int(suffix.Int64())+5)

	paddedInput := make([]byte, 0, len(pBs)+len(input)+len(sBs))
	paddedInput = append(paddedInput, pBs...)
	paddedInput = append(paddedInput, input...)
	paddedInput = append(paddedInput, sBs...)

	return paddedInput, nil
}

func detectEncryptionMode(input []byte) CipherMode {
	m := make(map[string]int)
	chunks := chunkByteSlice(input, 16)
	for _, bs := range chunks {
		_, pr := m[string(bs)]
		if pr {
			return ECB
		} else {
			m[string(bs)] = 1
		}
	}
	return CBC
}

const (
	C12_KEY       = "c554a7e2c24337ff0fea11c9c816a8d4"
	secretMessage = "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg\naGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq\ndXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg\nYnkK"
)

func ecbOracle(input []byte) (*EncryptionResult, error) {
	blockSize := 16

	key, err := hex.DecodeString(C12_KEY)
	if err != nil {
		return nil, fmt.Errorf("error decoding hex string: %v", err)
	}

	msg, err := base64.StdEncoding.DecodeString(secretMessage)
	if err != nil {
		return nil, fmt.Errorf("error decoding string: %v", err)
	}

	dst := make([]byte, 0, len(input)+len(msg))
	dst = append(dst, input...)
	dst = append(dst, msg...)

	wrappedPaddedInput, err := pkcs7Padding(dst, blockSize)
	if err != nil {
		return nil, fmt.Errorf("error padding input: %v", err)
	}

	encryptedInput, err := aesECBModeEncrypt(key, wrappedPaddedInput, nil)
	if err != nil {
		return nil, fmt.Errorf("error encrypting in ecb mode: %v", err)
	}
	result := &EncryptionResult{
		encrypted: encryptedInput,
		mode:      ECB,
	}
	return result, nil
}

var randomPrefix = generateRandomPrefix()

func ecbOracleHard(input []byte) (*EncryptionResult, error) {
	prefixedInput := make([]byte, 0, len(randomPrefix)+len(input))
	prefixedInput = append(prefixedInput, randomPrefix...)
	prefixedInput = append(prefixedInput, input...)
	result, err := ecbOracle(prefixedInput)
	if err != nil {
		return nil, errors.New("error encrypting result")
	}
	return result, nil
}
