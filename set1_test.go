package cryptopals

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	//"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestHammingDistance(t *testing.T) {
	t.Run("hamming distance", func(t *testing.T) {
		s1 := "this is a test"
		s2 := "wokka wokka!!!"
		expectedDistance := 37
		actualDistance, err := hammingDistance([]byte(s1), []byte(s2))
		assertNoError(t, err)
		assertEqual(t, actualDistance, expectedDistance)
	})
}

func TestS1C6(t *testing.T) {
	t.Run("break repeating-key xor", func(t *testing.T) {
		distances := DistanceList{}
		minKeysize := 2
		maxKeysize := 40
		path := filepath.Join("data", "s1c6_data.txt")

		data, err := os.ReadFile(path)
		assertNoError(t, err)

		dataBytes, err := base64.StdEncoding.DecodeString(string(data))
		assertNoError(t, err)

		for i := minKeysize; i <= maxKeysize; i++ {
			meanDistance, err := meanBlockHammingDistance(dataBytes, i)
			assertNoError(t, err)
			distances = append(distances, DistanceMap{i, meanDistance})
		}
		slices.SortFunc(distances, func(a, b DistanceMap) int {
			if a.Distance < b.Distance {
				return -1
			}
			if a.Distance > b.Distance {
				return 1
			}
			return 0
		})
		var bestKey []byte
		bestScore := 0
		for i := range 3 {
			key, score := repeatingKeyXor(dataBytes, distances[i])
			if bestScore < score {
				bestScore = score
				bestKey = key
			}
			assertEqual(t, "Terminator X: Bring the noise", string(bestKey))
		}
	})
}

func TestS1C7(t *testing.T) {
	t.Run("aes in ecb mode", func(t *testing.T) {
		key := "YELLOW SUBMARINE" // 16 bytes long
		path := filepath.Join("data", "s1c7_data.txt")

		data, err := os.ReadFile(path)
		assertNoError(t, err)

		dataBytes, err := base64.StdEncoding.DecodeString(string(data))
		assertNoError(t, err)

		dst, err := aesECBModeDecrypt([]byte(key), dataBytes, nil)
		assertNoError(t, err)

		expected, err := os.ReadFile("data/s1c7_result.txt")
		assertNoError(t, err)
		assertEqual(t, string(dst), string(expected))
	})
}

func TestS1C8(t *testing.T) {
	t.Run("detect aes in ecb Mode", func(t *testing.T) {
		path := filepath.Join("data", "s1c8_data.txt")

		//data, err := os.ReadFile(path)
		f, err := os.Open(path)
		assertNoError(t, err)
		defer f.Close()

		scanner := bufio.NewScanner(f)
		lineCount := 0
		bestSum := 0
		bestLineNum := 0
		for scanner.Scan() {
			m := make(map[string]int)
			line := scanner.Text()
			bytes, err := hex.DecodeString(string(line))
			assertNoError(t, err)

			chunks := chunkByteSlice(bytes, 16)
			for _, bs := range chunks {
				_, pr := m[string(bs)]
				if pr {
					m[string(bs)]++
				} else {
					m[string(bs)] = 1
				}
			}
			sum := 0
			for _, v := range m {
				if v > 1 {
					sum += v
				}
			}
			if sum > bestSum {
				bestSum = sum
				bestLineNum = lineCount
			}
			lineCount++
		}
		//fmt.Printf("best line: %v\ncontent: %v\n", bestLineNum, bestLine)
		assertEqual(t, 132, bestLineNum)
	})
}
