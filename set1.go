package cryptopals

import (
	"bufio"
	b64 "encoding/base64"
	hex "encoding/hex"
	"fmt"
	"io"
	"log"
	"os"
	"unicode/utf8"
)

// Problem 1 Constants
const (
	data   = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f6e6f7573206d757368726f6f6d"
	result = "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtlIGEgcG9pc29ub3VzIG11c2hyb29t"
	// Problem 2 Cosntants
	p2String1 = "1c0111001f010100061a024b53535009181c"
	p2String2 = "686974207468652062756c6c277320657965"
	p2Result  = "746865206b696420646f6e277420706c6179"
	// Problem 3 Constants
	p3HexString = "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"
)

func ProblemFive() {
	testCases := []struct {
		name           string
		input          string
		expectedOutput string
	}{
		{
			name:           "Problem 5: Poem Test",
			input:          "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal",
			expectedOutput: "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f",
		},
	}
	key := "ICE"
	for _, tc := range testCases {
		encodedBytes := repeatingXor(tc.input, key)
		actualOutput := hex.EncodeToString(encodedBytes)
		if tc.expectedOutput != actualOutput {
			log.Fatalf("expected: %v\nactual: %v\n", tc.expectedOutput, actualOutput)
		}
	}
}

func problemFour() {
	filename := "./data.txt"
	file, _ := os.Open(filename)
	defer file.Close()
	scanner := bufio.NewScanner(file)
	var finalResult SingleByteXorResult

	for scanner.Scan() {
		line := scanner.Text()
		hBytes, _ := hex.DecodeString(line)
		possibleResult := singleByteXor(hBytes)
		if possibleResult.EnglishScore > finalResult.EnglishScore {
			finalResult = possibleResult
		}
	}
	fmt.Printf("Final Result: %+v\n", finalResult)
}

func runeTest() {
	for i := range 512 {
		myRune := rune(i)
		buf := make([]byte, utf8.UTFMax)
		n := utf8.EncodeRune(buf, myRune)
		runeBytes := buf[:n]
		fmt.Printf("Rune Value: %v Character: %c, Byte Value: %v\n", myRune, myRune, runeBytes)
	}
}

func problemThree() {
	fmt.Println("Problem 3:")

	hb, _ := hex.DecodeString(p3HexString)

	fmt.Printf("Input hex string in text fmt: %v\n", string(hb))

	r := singleByteXor(hb)

	fmt.Printf("Most likely result %v\n", r.ResultText)
	fmt.Printf("Most likely score %v\n", r.EnglishScore)
	fmt.Printf("Most likely key %v(%v)\n", r.Key, string(rune(r.Key)))
}

func problemTwo() {
	fmt.Println("Problem 2:")

	// Implied that the strings are of equal length
	hb1, _ := hex.DecodeString(p2String1)
	hb2, _ := hex.DecodeString(p2String2)
	sliceLen := len(hb1)
	dst := make([]byte, sliceLen)

	for i := range sliceLen {
		dst[i] = hb1[i] ^ hb2[i]
	}
	dstHexString := hex.EncodeToString(dst)
	s := fmt.Sprintf("%v ^ %v = %v\n", p2String1, p2String2, dstHexString)

	io.WriteString(os.Stdout, s)

	if dstHexString == p2Result {
		fmt.Println("P2 Results match!")
	}
}

func problemOne() {
	fmt.Println("Problem 1:")
	hexBytes, err := hex.DecodeString(data)
	if err != nil {
		log.Fatalf("problem decoding hex string to bytes: %v", err)
	}
	b64String := b64.StdEncoding.EncodeToString(hexBytes)
	s := fmt.Sprintf("Hex -> B64 string is %v\n", b64String)

	io.WriteString(os.Stdout, s)

	if b64String == result {
		fmt.Println("P1 Results match!")
	}
}
