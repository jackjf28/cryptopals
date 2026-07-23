package cryptopals

import (
	"crypto/aes"
	"crypto/rand"
	"fmt"
	"log"
)

type ECBOptions struct {
	BlockSize int
}
type (
	ECBDecryptOptions ECBOptions
	ECBEncryptOptions ECBOptions
)

func aesECBModeDecrypt(key []byte, encryptedData []byte, opts *ECBDecryptOptions) ([]byte, error) {
	blockSize := 16
	if opts != nil && opts.BlockSize > 0 {
		blockSize = opts.BlockSize
	}
	cipher, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, fmt.Errorf("error creating new aes cipher %+v", err)
	}

	dst := make([]byte, len(encryptedData))

	for i := 0; i < len(encryptedData); i += blockSize {
		end := i + blockSize
		if end > len(encryptedData) {
			end = len(encryptedData)
			cipher.Decrypt(dst[i:end], encryptedData[i:end])
			break
		}
		cipher.Decrypt(dst[i:i+blockSize], encryptedData[i:i+blockSize])
	}
	return dst, nil
}

func aesECBModeEncrypt(key []byte, data []byte, opts *ECBEncryptOptions) ([]byte, error) {
	blockSize := 16
	if opts != nil && opts.BlockSize > 0 {
		blockSize = opts.BlockSize
	}
	cipher, err := aes.NewCipher([]byte(key))
	if err != nil {
		return nil, fmt.Errorf("error creating new aes cipher %+v", err)
	}

	dst := make([]byte, len(data))

	for i := 0; i < len(data); i += blockSize {
		end := i + blockSize
		if end > len(data) {
			end = len(data)
			cipher.Encrypt(dst[i:end], data[i:end])
			break
		}
		cipher.Encrypt(dst[i:i+blockSize], data[i:i+blockSize])
	}
	return dst, nil
}

func aesCBCModeEncrypt(input []byte, key []byte, iv []byte) ([]byte, error) {
	dst := make([]byte, len(input))
	pc := iv
	for i := 0; i < len(input); i += len(key) {
		end := i + len(key)
		cipher, err := xor(pc, input[i:end])
		if err != nil {
			return nil, fmt.Errorf("error performing xor: %v", err)
		}
		pc, err = aesECBModeEncrypt(key, cipher, nil)
		if err != nil {
			return nil, fmt.Errorf("error performing ecb encrypt: %v", err)
		}
		copy(dst[i:], pc)
	}
	return dst, nil
}

func aesCBCModeDecrypt(input []byte, key []byte, iv []byte) ([]byte, error) {
	dst := make([]byte, len(input))

	// decrypt first block using IV
	prev := iv
	for i := 0; i < len(input); i += len(key) {
		end := i + len(key)
		// First perform block cipher decryption on current ciphertext
		pc, err := aesECBModeDecrypt(key, input[i:end], nil)
		if err != nil {
			return nil, fmt.Errorf("error performing ecb decrypt %v", err)
		}
		// then use the output of the ecb decrypt to xor with the previous block of ciphertext
		plaintext, err := xor(pc, prev)
		if err != nil {
			return nil, fmt.Errorf("error performing xor %v", err)
		}
		// copy plaintext into buffer
		copy(dst[i:], plaintext)
		prev = input[i:end]
	}
	return dst, nil
}

func generateBytes(blockSize int) []byte {
	buf := make([]byte, blockSize)
	_, err := rand.Read(buf)
	if err != nil {
		log.Fatalf("error while generating random string: %s", err)
	}
	return buf
}
