package cryptopals

import (
	"bytes"
	"errors"
	"fmt"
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
	ciphertextLength, err := detectCipherLength(oracle)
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

	// now the target offset and last block byte length is known
	//  we should be able to use (blockSize - tBlockLength) + blockSize as our attack input

	attackInputPrefix := blockSize - tBlockLength
	fmt.Printf("padding: %v\n", attackInputPrefix)
	fmt.Printf("prefix len: %v\n", (blockSize*targetBlockOffset)+tBlockLength)
	blockCount := (ciphertextLength / blockSize) - targetBlockOffset
	ptextResult := make([]byte, 0, ciphertextLength-1)
	prevBlock := bytes.Repeat([]byte{0xAB}, blockSize)
	for i := range blockCount {
		block, err := decryptBlock(oracle, prevBlock, i, blockSize, targetBlockOffset, attackInputPrefix)
		if err != nil {
			return nil, err
		}
		prevBlock = block
		ptextResult = append(ptextResult, block...)
		//fmt.Printf("blocknum: %v\n ptextresult: %v\n", i, ptextResult)
	}
	return ptextResult, nil
}
