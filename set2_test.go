package cryptopals

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestS2C9(t *testing.T) {
	t.Run("implement pkcs#7 padding", func(t *testing.T) {
		input := "YELLOW SUBMARINE"
		expected := "YELLOW SUBMARINE\x04\x04\x04\x04"
		blockLength := 20

		actual, err := pkcs7Padding([]byte(input), blockLength)
		assertNoError(t, err)
		assertEqual(t, string(actual), expected)
	})
}

func TestS2C10(t *testing.T) {
	t.Run("implement cbc mode", func(t *testing.T) {
		key := "YELLOW SUBMARINE"
		iv := bytes.Repeat([]byte{0x00}, len(key))
		expectedPath := filepath.Join("data", "s2c10_output.txt")
		expected, err := os.ReadFile(expectedPath)
		assertNoError(t, err)

		path := filepath.Join("data", "s1c10_data.txt")
		bs, err := os.ReadFile(path)
		assertNoError(t, err)

		decodedBs, err := base64.StdEncoding.DecodeString(string(bs))
		assertNoError(t, err)

		decrypted, err := aesCBCModeDecrypt(decodedBs, []byte(key), iv)
		assertNoError(t, err)

		assertEqual(t, string(expected), string(decrypted))
	})
	t.Run("test cbc mode", func(t *testing.T) {
		key := "YELLOW SUBMARINE"
		input := "hello, world!"
		iv := bytes.Repeat([]byte{0x00}, len(key))
		paddedInput, err := pkcs7Padding([]byte(input), len(key))
		assertNoError(t, err)

		encrypted, err := aesCBCModeEncrypt(paddedInput, []byte(key), iv)
		assertNoError(t, err)

		decrypted, err := aesCBCModeDecrypt(encrypted, []byte(key), iv)
		assertNoError(t, err)
		assertEqual(t, string(paddedInput), string(decrypted))
	})
	t.Run("test ecb mode encrypt", func(t *testing.T) {
		key := "YELLOW SUBMARINE"
		input := "hello, world!"
		paddedInput, err := pkcs7Padding([]byte(input), len(key))
		assertNoError(t, err)

		encryptedInput, err := aesECBModeEncrypt([]byte(key), paddedInput, nil)
		assertNoError(t, err)

		actual, err := aesECBModeDecrypt([]byte(key), encryptedInput, nil)
		assertNoError(t, err)
		assertEqual(t, string(actual), string(paddedInput))
	})
}

func TestS2C11(t *testing.T) {
	t.Run("ecb/cbc detection", func(t *testing.T) {
		// need 2 clean 16 byte blocks, minimum left padding in oracle is 5,
		//  so to fill that out - we need 11 more bytes, 43 total will detect ecb
		input := bytes.Repeat([]byte{0xAB}, 43)
		encryptedResult, err := encryptionOracle(input)
		encryptionMode := detectEncryptionMode(encryptedResult.encrypted)
		assertNoError(t, err)
		assertEqual(t, encryptionMode, encryptedResult.mode)
	})
	t.Run("test wrap bytes", func(t *testing.T) {
		input := "hello , world"
		inputBytes := []byte(input)
		_, err := wrapInBytes(inputBytes)
		assertNoError(t, err)
	})
}

func TestS2C12(t *testing.T) {
	t.Run("detect block size", func(t *testing.T) {
		expected := 16
		actual, err := detectBlockSize(ecbOracle)
		assertNoError(t, err)
		assertEqual(t, actual, expected)
	})
	t.Run("detect encryption mode", func(t *testing.T) {
		input := bytes.Repeat([]byte{0xAB}, 48)
		expected := ECB

		actual, err := ecbOracle(input)
		assertNoError(t, err)

		detectEncryptionMode(actual.encrypted)
		assertEqual(t, expected, actual.mode)
	})
	t.Run("detect first ciphertext byte", func(t *testing.T) {
		expected := 0x2A
		blockSize, err := detectBlockSize(ecbOracle)
		assertNoError(t, err)
		input := bytes.Repeat([]byte{0xAB}, blockSize-1)
		// last character is the first byte of the secret message ciphertext
		res, err := ecbOracle(input)
		assertNoError(t, err)
		actual := res.encrypted
		assertEqual(t, byte(expected), actual[len(actual)-1])
	})
	t.Run("get first plaintext byte", func(t *testing.T) {
		blockSize, err := detectBlockSize(ecbOracle)
		assertNoError(t, err)
		bs := bytes.Repeat([]byte{0xAB}, blockSize-1)
		ciphertextByte, err := getCiphertextByte(1, 16)
		assertNoError(t, err)
		var plaintextByte byte
		for i := range 256 {
			input := append(bs, byte(i))
			res, err := ecbOracle(input)
			assertNoError(t, err)
			data := res.encrypted
			if ciphertextByte == data[len(data)-1] {
				plaintextByte = byte(i)
				break
			}
		}
		fmt.Printf("ciphertext: %x, plaintext: %x\n", ciphertextByte, plaintextByte)
	})

	t.Run("byte-at-a-time ecb decryption - easy", func(t *testing.T) {
		result, err := byteAtATimeDecryptEasy(ecbOracle)
		assertNoError(t, err)
		fmt.Printf("result: %v\n", string(result))
	})

	t.Run("test k=v parser", func(t *testing.T) {
		cases := []struct {
			Name                  string
			Input                 string
			ExpectedKeyValuePairs KeyValuePairs
		}{
			{
				"simple use case",
				"foo=bar",
				KeyValuePairs{
					"foo": "bar",
				},
			},
			{
				"multiple kvps",
				"foo=bar&baz=qux&zap=zazzle",
				KeyValuePairs{
					"foo": "bar",
					"baz": "qux",
					"zap": "zazzle",
				},
			},
		}
		for _, test := range cases {
			t.Run(test.Name, func(t *testing.T) {
				kvps, err := parseKeyValuePairs(test.Input)
				assertNoError(t, err)
				assertEqual(t, test.ExpectedKeyValuePairs, kvps)
			})
		}
	})
	t.Run("test new profile", func(t *testing.T) {
		cases := []struct {
			Name                   string
			Input                  string
			ExpectedProfile        Profile
			ExpectedEncodedProfile string
		}{
			{
				"basic profile test",
				"jack@abc.org",
				Profile{
					Email: "jack@abc.org",
					ID:    10,
					Role:  "user",
				},
				"email=jack@abc.org&id=10&role=user",
			},
			{
				"illegal characters entered",
				"jack@abc.org&role=admin",
				Profile{
					Email: "jack@abc.orgroleadmin",
					ID:    10,
					Role:  "user",
				},
				"email=jack@abc.orgroleadmin&id=10&role=user",
			},
		}
		for _, test := range cases {
			t.Run(test.Name, func(t *testing.T) {
				actual := NewProfile(test.Input)
				assertEqual(t, test.ExpectedProfile, *actual)
				assertEqual(t, test.ExpectedEncodedProfile, actual.String())
			})
		}
	})
	t.Run("encrypt decrypt profile", func(t *testing.T) {
		cases := []struct {
			Name                   string
			Input                  string
			ExpectedProfile        Profile
			ExpectedEncodedProfile string
		}{
			{
				"basic profile test",
				"jack@abc.org",
				Profile{
					Email: "jack@abc.org",
					ID:    10,
					Role:  "user",
				},
				"email=jack@abc.org&id=10&role=user",
			},
		}
		for _, test := range cases {
			t.Run(test.Name, func(t *testing.T) {
				profile := NewProfile(test.Input)
				assertEqual(t, test.ExpectedProfile, *profile)
				bs, err := profile.EncryptProfile()
				assertNoError(t, err)
				actual, err := DecryptProfile(bs)
				assertNoError(t, err)
				assertEqual(t, test.ExpectedEncodedProfile, actual.String())
			})
		}
	})
}

func TestS2C13(t *testing.T) {
	t.Run("ecb cut-and-paste oracle attack", func(t *testing.T) {
		// 14 bytes needed for role value cutoff
		input := strings.Repeat("A", 14)
		expected := fmt.Sprintf("email=%s&id=10&role=admin", input)
		encryptedProfile, err := profile_for(input)
		assertNoError(t, err)
		blockCount := len(encryptedProfile) / 16
		preBlock := encryptedProfile[:(blockCount-1)*16]

		// admin -> 5 bytes, add pcks7 padding 0xB
		// role= 6 bytes + "A"*10
		adminInput := strings.Repeat("A", 10)
		pcks7Pad := bytes.Repeat([]byte{0xB}, 11)
		adminProfile, err := profile_for(adminInput + "admin" + string(pcks7Pad))
		assertNoError(t, err)
		adminBlock := adminProfile[16:32]

		forgedBlock := make([]byte, 0, len(preBlock)+len(adminBlock))
		forgedBlock = append(forgedBlock, preBlock...)
		forgedBlock = append(forgedBlock, adminBlock...)
		spoofedProfile, err := DecryptProfile(forgedBlock)
		assertNoError(t, err)

		assertEqual(t, expected, spoofedProfile.String())
	})
}

// TODO: issue - if random prefix is 1 byte less than a full block (i.e. 15, 31,...) it doesn't
// decrypt properly.
func TestS2C14(t *testing.T) {
	t.Run("byte-at-a-time ecb decryption - hard", func(t *testing.T) {
		path := filepath.Join("data", "s2c12-14_result.txt")

		expected, err := os.ReadFile(path)
		actual, err := byteAtATimeDecryptHard(ecbOracleHard)
		assertNoError(t, err)
		assertEqual(t, expected, actual)
	})
}

func TestS2C15(t *testing.T) {
	t.Run("validate pkcs7 padding", func(t *testing.T) {
		cases := []struct {
			Name           string
			Input          string
			ExpectedOutput string
			Valid          bool
			ExpectedError  error
		}{
			{
				"valid padding",
				"ICE ICE BABY\x04\x04\x04\x04",
				"ICE ICE BABY",
				true,
				nil,
			},
			{
				"invalid padding 1",
				"ICE ICE BABY\x05\x05\x05\x05",
				"",
				false,
				ErrPkcs7PaddingBytesMismatch,
			},
			{
				"invalid padding 2",
				"ICE ICE BABY\x01\x02\x03\x04",
				"",
				false,
				ErrPkcs7PaddingBytesMismatch,
			},
		}
		for _, test := range cases {
			t.Run(test.Name, func(t *testing.T) {
				bs := []byte(test.Input)
				if test.Valid {
					actual, err := stripPkcs7Padding(bs)
					actualStr := string(actual)
					assertNoError(t, err)
					assertEqual(t, test.ExpectedOutput, actualStr)
				} else {
					_, err := stripPkcs7Padding(bs)
					assertError(t, err, test.ExpectedError)
				}
			})
		}
	})
}

func TestS2C16(t *testing.T) {
	t.Run("test oracle functions", func(t *testing.T) {
		cases := []struct {
			Name     string
			Input    string
			Expected bool
		}{
			{
				"basic",
				"the quick brown fox",
				false,
			},
			{
				"isadmin",
				";admin=true;",
				false,
			},
		}
		for _, test := range cases {
			t.Run(test.Name, func(t *testing.T) {
				enc, iv, err := cbcBitFlipEncrypt(test.Input)
				assertNoError(t, err)
				actual, err := cbcBitFlipValidateAdmin(enc, iv)
				assertNoError(t, err)
				assertEqual(t, actual, test.Expected)
			})
		}
	})
	t.Run("cbc bitflip attack", func(t *testing.T) {
		cases := []struct {
			Name     string
			Input    string
			Expected bool
		}{
			{
				"isadmin",
				";admin=true;", // target bytes 0, 6, 11
				true,
			},
		}
		for _, test := range cases {
			t.Run(test.Input, func(t *testing.T) {
				// 16 bytes to use
				prefixBlock := make([]byte, BlockSize)
				inputBytes := []byte(test.Input)
				flipBit(inputBytes, 0, 7)
				flipBit(inputBytes, 6, 7)
				flipBit(inputBytes, 11, 7)
				payload := append(prefixBlock, inputBytes...)

				enc, iv, err := cbcBitFlipEncrypt(string(payload))
				assertNoError(t, err)
				// 32 byte prefix, so we offset by 32 bytes
				//  we could determine the number of prefix bytes but I'm lazy and we've done this in
				//  previous excercises
				// modify ciphertext bytes that correspond to prefix block
				flipBit(enc, 32+0, 7)
				flipBit(enc, 32+6, 7)
				flipBit(enc, 32+11, 7)

				actual, err := cbcBitFlipValidateAdmin(enc, iv)
				assertNoError(t, err)
				assertEqual(t, actual, test.Expected)
				test := byte(1 << 7)
				fmt.Printf("test: %b\n", test)
			})
		}
	})
}
