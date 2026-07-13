package cryptopals

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"math/big"
	"math/bits"
)

func hammingDistance(b1 []byte, b2 []byte) (int, error) {
	if len(b1) != len(b2) {
		return -1, fmt.Errorf("string lengths do not match: %v != %v", len(b1), len(b2))
	}
	// XOR bytes and count the number of 1's
	distance := 0
	for i := range len(b1) {
		xorResult := b1[i] ^ b2[i]
		distance += bits.OnesCount8(xorResult)
	}
	return distance, nil
}

func meanBlockHammingDistance(data []byte, keySize int) (float64, error) {
	if len(data) < 2*keySize {
		return -1, fmt.Errorf("data is too small for key size %v", keySize)
	}

	maxBlocks := 10
	blocksCounted := 0
	totalDistance := float64(0)

	for j := range maxBlocks {
		b1Index := j * keySize
		b2Index := b1Index + keySize
		b3Index := b2Index + keySize

		if b3Index > len(data) {
			break
		}

		firstBlock := data[b1Index:b2Index]
		secondBlock := data[b2Index:b3Index]

		distance, err := hammingDistance(firstBlock, secondBlock)
		if err != nil {
			return -1, err
		}
		normalizedDistance := float64(distance) / float64(keySize)
		totalDistance += normalizedDistance
		blocksCounted++
	}
	meanDistance := totalDistance / float64(blocksCounted)

	return meanDistance, nil
}

func chunkByteSlice(data []byte, chunkSize int) [][]byte {
	var chunks [][]byte
	for i := 0; i < len(data); i += chunkSize {
		end := min(i+chunkSize, len(data))
		chunks = append(chunks, data[i:end])
	}
	return chunks
}

func transpose2DSlice(data [][]byte) [][]byte {
	if len(data) == 0 {
		return [][]byte{}
	}
	// Find max col length to define row count
	maxCols := 0
	for _, row := range data {
		if len(row) > maxCols {
			maxCols = len(row)
		}
	}

	transposed := make([][]byte, maxCols)

	// fill matrix
	for i := range maxCols {
		for _, row := range data {
			if i < len(row) {
				transposed[i] = append(transposed[i], row[i])
			}
		}
	}
	return transposed
}

func calcEnglishScore(candidateBytes []byte) int {
	score := 0
	for _, b := range candidateBytes {
		if b == ' ' || b >= 'a' && b <= 'z' {
			score++
		}
	}
	return score
}

func compareXORWithSingleByte(bArr []byte, key byte) []byte {
	dst := make([]byte, len(bArr))
	for i, b := range bArr {
		dst[i] = b ^ key
	}
	return dst
}

type SingleByteXorResult struct {
	ResultText   string
	Key          byte
	EnglishScore int
}

func singleByteXor(bArr []byte) SingleByteXorResult {
	var r SingleByteXorResult

	for i := range 256 {
		dst := compareXORWithSingleByte(bArr, byte(i))
		score := calcEnglishScore(dst)
		if score > r.EnglishScore {
			r.ResultText = string(dst)
			r.Key = byte(i)
			r.EnglishScore = score
		}
	}
	return r
}

func xor(input []byte, key []byte) ([]byte, error) {
	if len(input) != len(key) {
		return nil, fmt.Errorf("mismatched byte slice lengths: %v, %v", len(input), len(key))
	}
	result := make([]byte, len(input))
	for i := range len(input) {
		result[i] = input[i] ^ key[i]
	}
	return result, nil
}

type DistanceMap struct {
	KeySize  int
	Distance float64
}

type DistanceList []DistanceMap

func repeatingXor(input string, key string) []byte {
	inputBytes := []byte(input)
	keyBytes := []byte(key)
	resultBytes := make([]byte, len(inputBytes))
	for i, b := range inputBytes {
		resultBytes[i] = b ^ keyBytes[i%len(keyBytes)]
	}
	return resultBytes
}

func repeatingKeyXor(data []byte, distances DistanceMap) ([]byte, int) {
	chunks := chunkByteSlice(data, distances.KeySize)
	transposedChunks := transpose2DSlice(chunks)

	var key []byte
	score := 0
	for _, tc := range transposedChunks {
		r := singleByteXor(tc)
		key = append(key, r.Key)
		score += r.EnglishScore
	}
	return key, score
}

func detectBlockSize(f func(in []byte) (*EncryptionResult, error)) (int, error) {
	maxBlockSize := 32
	curLen := 0
	for i := range maxBlockSize {
		bs := bytes.Repeat([]byte{byte(i)}, i)
		res, err := f(bs)
		resLen := len(res.encrypted)
		if err != nil {
			return -1, fmt.Errorf("error when calling func: %v", err)
		}
		if curLen == 0 {
			curLen = resLen
		} else if curLen != resLen {
			diff := resLen - curLen
			return diff, nil
		}
	}
	return -1, fmt.Errorf("block size could not be found")
}

func detectCipherLength(f func(in []byte) (*EncryptionResult, error)) (int, error) {
	l, err := f([]byte{})
	if err != nil {
		return -1, nil
	}
	return len(l.encrypted), nil
}

func printBytes(data []byte) {
	blockSize := 16
	for i := 0; i < len(data); i += blockSize {
		end := min(i+blockSize, len(data))
		fmt.Printf("%x\n", data[i:end])
	}
	fmt.Println()
}

func getCiphertextByte(offset int, blockSize int) (byte, error) {
	input := bytes.Repeat([]byte{0xAB}, blockSize-offset)
	// last character is the first byte of the secret message ciphertext
	res, err := ecbOracle(input)
	if err != nil {
		return 0x00, fmt.Errorf("error encrypting data: %v", err)
	}
	data := res.encrypted
	return data[len(data)-1], nil
}

func buildCipherDictionary(
	oracle func([]byte) (*EncryptionResult, error),
	prefixBytes []byte,
	prefixBlockOffset int,
	attackPadding int,
) (map[string]byte, error) {
	start := (16 * prefixBlockOffset) + attackPadding
	end := start + 16
	m := make(map[string]byte)
	for i := range 256 {
		in := make([]byte, len(prefixBytes)+1)
		copy(in, prefixBytes)
		in[len(in)-1] = byte(i)

		res, err := oracle(in)
		if err != nil {
			return nil, fmt.Errorf("error encrypting data: %v", err)
		}
		data := res.encrypted
		// start and end are used to target a specific block
		//  for instance, if we know the first 16 bytes of the ciphertext,
		//  we target the next 16 - where start = 16 and end = 32
		m[string(data[start:end])] = byte(i)
	}
	return m, nil
}

func generateRandomPrefix() []byte {
	n, err := rand.Int(rand.Reader, big.NewInt(100))
	if err != nil {
		panic(err)
	}
	_ = n
	prefix := make([]byte, n.Int64())
	_, err = rand.Read(prefix)
	if err != nil {
		panic(err)
	}
	fmt.Printf("prefix len: %v\n", len(prefix))
	return prefix
}
