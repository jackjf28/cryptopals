package cryptopals

import (
	"bytes"
	"errors"
)

func byteAtATimeDecryptEasy(oracle func([]byte) (*EncryptionResult, error)) ([]byte, error) {
	blockSize, err := detectBlockSize(ecbOracle)
	if err != nil {
		return nil, err
	}
	ciphertextLength, err := detectCipherLength(ecbOracle)
	if err != nil {
		return nil, err
	}
	blockCount := ciphertextLength / blockSize
	ptextResult := make([]byte, 0, ciphertextLength)
	prevBlock := bytes.Repeat([]byte{0xAB}, blockSize)
	for i := range blockCount {
		block, err := decryptBlock(oracle, prevBlock, i, blockSize, 0, 0)
		if err != nil {
			return nil, err
		}
		prevBlock = block
		ptextResult = append(ptextResult, block...)
	}
	return ptextResult, nil
}

func decryptBlock(
	oracle func([]byte) (*EncryptionResult, error),
	prevBlock []byte,
	blockOffset int,
	blockSize int,
	prefixBlockOffset int,
	attackPadding int,
) ([]byte, error) {
	block := make([]byte, 0, blockSize)
	start := ((blockOffset + prefixBlockOffset) * blockSize) + attackPadding
	end := start + blockSize
	for j := range blockSize {
		prefixBytes := make([]byte, 0, blockSize+attackPadding)
		prefixBytes = append(prefixBytes, bytes.Repeat([]byte{0xAB}, attackPadding)...)
		prefixBytes = append(prefixBytes, prevBlock[j+1:]...)
		prefixBytes = append(prefixBytes, block...)

		m, err := buildCipherDictionary(oracle, prefixBytes, prefixBlockOffset, attackPadding)
		if err != nil {
			return nil, err
		}

		res, err := oracle(
			append(bytes.Repeat([]byte{0xAB}, attackPadding), bytes.Repeat([]byte{0xAB}, blockSize-1-j)...),
		)
		if err != nil {
			return nil, err
		}
		data := res.encrypted
		if end > len(data) {
			end = end - attackPadding
		}
		plaintextByte, _ := m[string(data[start:end])]

		block = append(block, plaintextByte)
	}
	return block, nil
}

func byteAtATimeDecryptHard(oracle func([]byte) (*EncryptionResult, error)) ([]byte, error) {
	blockSize, err := detectBlockSize(oracle)
	if err != nil {
		return nil, err
	}

	// create base ciphertext
	cipherNoInput, err := oracle([]byte{})
	if err != nil {
		return nil, err
	}
	cniText := cipherNoInput.encrypted

	// find the first block to change when bytes are added
	// that'll be the basis for how many bytes to add to our
	// input.
	attempt, err := oracle([]byte{0xAB})
	if err != nil {
		return nil, err
	}
	attemptCiphertext := attempt.encrypted
	targetBlockOffset := -1
	bc := 0
	for i := 0; i < len(attemptCiphertext); i += blockSize {
		end := i + blockSize
		if !bytes.Equal(cniText[i:end], attemptCiphertext[i:end]) {
			targetBlockOffset = bc
			break
		}
		bc++
	}
	if targetBlockOffset < 0 {
		return nil, errors.New("target block not found")
	}
	plaintext := make([]byte, 0, blockSize)
	verifyBlock := bytes.Repeat([]byte{0xAB}, blockSize)
	tBlockStart := targetBlockOffset * blockSize
	tBlockEnd := tBlockStart + blockSize
	tBlockLength := 0
	// need to keep adding bytes until the ciphertext block at the offset stops changing
	for i := range blockSize {
		plaintext = append(plaintext, 0xAB)
		r, err := oracle(plaintext)
		if err != nil {
			return nil, err
		}
		encrypted := r.encrypted
		if bytes.Equal(encrypted[tBlockStart:tBlockEnd], verifyBlock) {
			// BAXX i=0, BAAX i=1, BAAA i=2, BAAA i=3, where blockSize = 4
			// BBAX i=0, BBAA i=1, BBAA i=2, where blockSize = 4
			// makes sense that the length of the unknown prefix is blockSize - i
			tBlockLength = (blockSize - i)
			break
		}
		verifyBlock = encrypted[tBlockStart:tBlockEnd]
	}
	attackInputPadding := blockSize - tBlockLength
	// ciphertextLength, err := detectCipherLength(oracle)
	// _ = ciphertextLength - ((blockSize * targetBlockOffset) + tBlockLength)
	ptextResult, err := crackEcb(oracle, targetBlockOffset, (11*blockSize)+attackInputPadding)
	if err != nil {
		return nil, err
	}
	return ptextResult, nil
}

// create a less complicated crackECB func
// instead of adjusting to a specific window, we can pass in the length of our expected secret length
// fill that with our attack bytes and shift left until we have all secret bytes
func crackEcb(
	oracle func([]byte) (*EncryptionResult, error),
	prefixBlockOffset int,
	expectedSecretLength int,
) ([]byte, error) {
	blockSize := 16
	ptextResult := make([]byte, 0, expectedSecretLength)

	for match := true; match; {
		prefixBytes := make([]byte, expectedSecretLength)
		match = false

		prefixLen := expectedSecretLength - len(ptextResult) - 1
		prefixBytes = prefixBytes[:prefixLen]

		cipher, err := oracle(prefixBytes)
		if err != nil {
			return nil, err
		}
		cipherBytes := cipher.encrypted
		// pull off full blocks of prefixBytes, so [:expectedSecretLength] contains our full message
		// without it, the bytes we are trying to crack wouldn't be part of the comparison
		// window would be shifted to analyze the incorrect bytes without it.
		cipherBytes = cipherBytes[(prefixBlockOffset * blockSize):]

		prefixBytes = append(prefixBytes, ptextResult...)

		prefixBytes = append(prefixBytes, 0xAB)
		for i := range 256 {
			prefixBytes[expectedSecretLength-1] = byte(i)
			pCipher, err := oracle(prefixBytes)
			if err != nil {
				return nil, err
			}
			pCipherBytes := pCipher.encrypted
			// pull off full blocks of prefixBytes, so [:expectedSecretLength] contains our full message
			pCipherBytes = pCipherBytes[(prefixBlockOffset * blockSize):]
			// we use [:expectedSecretLength] because all bytes after that are pcks7Padding
			if bytes.Equal(pCipherBytes[:expectedSecretLength], cipherBytes[:expectedSecretLength]) {
				ptextResult = append(ptextResult, byte(i))
				match = true
				break
			}
		}
	}
	result, err := stripPkcs7Padding(ptextResult)
	if err != nil {
		return nil, err
	}
	return result, nil
}
