package offchain

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"

	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	_ "github.com/consensys/gnark-crypto/ecc/bn254/fr/poseidon2"
	"github.com/consensys/gnark/backend/groth16"
	"golang.org/x/crypto/sha3"
)

// 密钥哈希定义
type KH struct {
	KeyHash string
}

// 读取明文
func ReadPlaintext(path string, maxLen int) ([]*big.Int, int, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, 0, err
	}

	if len(data) > maxLen {
		data = data[:maxLen]
	}

	plaintext := make([]*big.Int, maxLen)
	for i := 0; i < maxLen; i++ {
		if i < len(data) {
			plaintext[i] = big.NewInt(int64(data[i])) // byte → field element
		} else {
			plaintext[i] = big.NewInt(0) // padding
		}
	}
	return plaintext, len(data), nil
}

// 生成轮常量（使用 Keccak256 生成伪随机常数）
func RoundConstantGeneration() []*big.Int {
	rc := make([]*big.Int, ROUNDS)

	var seed [32]byte
	seed = sha3.Sum256(seed[:]) // c_0 = Keccak256(0)

	// BN254 标量域的素数
	p := fr.Modulus()

	for i := 0; i < ROUNDS; i++ {
		// c_i = Keccak256(c_{i-1}) mod p
		seed = sha3.Sum256(seed[:])
		// 将哈希结果转换为大整数
		hashValue := new(big.Int).SetBytes(seed[:])
		// 模以 BN254 标量域素数
		rc[i] = new(big.Int).Mod(hashValue, p)
	}

	return rc
}

// 生成密钥流
func MimcFunction(x *big.Int, key *big.Int, rc []*big.Int) *big.Int {
	var state fr.Element //运算定义是在大素数有限域上的
	state.SetBigInt(x)

	var k fr.Element //同上
	k.SetBigInt(key)

	// 轮函数实现
	for i := 0; i < ROUNDS; i++ {
		var c fr.Element
		c.SetBigInt(rc[i])

		// state = x_j + k + c_j
		state.Add(&state, &k)
		state.Add(&state, &c)

		// state = state^5
		var t fr.Element
		t.Square(&state)      //state^2
		t.Square(&t)          //state^4
		state.Mul(&t, &state) //state^5
	}

	output := new(big.Int)
	state.BigInt(output)

	return output
}

func KeystreamGeneration(key *big.Int, nonce *big.Int, length int) []*big.Int {
	rc := RoundConstantGeneration()
	keystream := make([]*big.Int, length)

	for i := 0; i < length; i++ {
		// ctr_i = nonce + i (mod p)
		ctr := new(big.Int).Add(nonce, big.NewInt(int64(i)))
		ctr.Mod(ctr, fr.Modulus())

		// keystream_i = MiMC(ctr_i)
		keystream[i] = MimcFunction(ctr, key, rc)
	}

	return keystream
}

// CTR模式下的MiMC加密
func MimcEncryption(plaintext []*big.Int, key *big.Int, nonce *big.Int, textLen int) []*big.Int {
	keystream := KeystreamGeneration(key, nonce, len(plaintext))
	ciphertext := make([]*big.Int, len(plaintext))

	for i := 0; i < len(plaintext); i++ {

		if i < textLen { // only encrypt valid region
			c := new(big.Int).Add(plaintext[i], keystream[i])
			c.Mod(c, fr.Modulus())
			ciphertext[i] = c
		} else {
			ciphertext[i] = big.NewInt(0) // padding region must be 0
		}
	}

	return ciphertext
}


// 将密文写为定长二进制文件
func WriteText(path string, ciphertext []*big.Int) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	for _, c := range ciphertext {
		var e fr.Element
		e.SetBigInt(c)

		bytes := e.Bytes()
		_, err := file.Write(bytes[:])
		if err != nil {
			return err
		}
	}

	return err
}

// 定义公共输入结构
type PublicInputs struct {
	Ciphertext [MAX_N]string `json:"ciphertext"`
	Selector   [MAX_N]string `json:"selector"`
	TextLen    int           `json:"textLen"`
	Commitment [MAX_N]string `json:"commitment"`
}

// 导出公共见证 public.json
func ExportPublicJSON(ciphertext []*big.Int, selector []*big.Int, textlen int, path string) error {
	if len(ciphertext) != MAX_N {
		return fmt.Errorf("ciphertext length must be %d, while got %d", MAX_N, len(ciphertext))
	}

	var pi PublicInputs
	for i := 0; i < MAX_N; i++ {
		pi.Ciphertext[i] = ciphertext[i].String()
		pi.Selector[i] = selector[i].String()
	}
	pi.TextLen = textlen

	jsonBytes, err := json.MarshalIndent(pi, "", "  ")
	if err != nil {
		return nil
	}

	return os.WriteFile(path, jsonBytes, 0644)
}

// 导出验证密钥 vk.bin
func ExportVerifyingKey(vk groth16.VerifyingKey, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = vk.WriteTo(file)
	return err
}

// 导出证明密钥 pk.bin
func ExportProvingKey(pk groth16.ProvingKey, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = pk.WriteTo(file)
	return err
}

// 导出证明 proof.bin
func ExportProof(proof groth16.Proof, path string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	_, err = proof.WriteTo(file)
	return err
}

// 计算密钥哈希
func KeyPoseidonHash(key *big.Int) []byte {
	poseidon2 := Poseidon2CaseMap["BN254"].Hash
	hashresult := Poseidon2Hash(poseidon2, key)

	return hashresult
}

// 导出密钥哈希 keyHash.json
func ExportKeyHash(keyhash []byte, path string) error {
	data := KH{
		KeyHash: hex.EncodeToString(keyhash),
	}

	jsonBytes, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, jsonBytes, 0644)
}

// 导出见证 witness.json
func ExportWitnessJSON(w *CTRMiMCCircuit, path string) error {
	data, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}

	return os.WriteFile(path, data, 0644)
}
