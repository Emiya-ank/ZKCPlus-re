package offchain

import (
	"fmt"
	"math/big"

	"github.com/consensys/gnark-crypto/ecc"
	"github.com/consensys/gnark-crypto/ecc/bn254/fr"
	"github.com/consensys/gnark/backend/groth16"
	_ "github.com/consensys/gnark/backend/witness"
	"github.com/consensys/gnark/frontend"
	"github.com/consensys/gnark/frontend/cs/r1cs"
	_ "github.com/consensys/gnark/frontend/cs/scs"
	_ "github.com/consensys/gnark/test/unsafekzg"
	"golang.org/x/crypto/sha3"
)

// 返回 1 当 x <= y，否则返回 0
func LessOrEqual(api frontend.API, x, y interface{}, bits int) frontend.Variable {
	xx := api.Sub(y, x) // y - x >= 0 ?

	// 分解成 bits 位二进制，最高位是符号位
	bin := api.ToBinary(xx, bits)

	// 确保最高位为 0 → 非负
	// 返回 1 表示 ok, 0 表示失败
	return api.IsZero(bin[bits-1])
}

// 轮函数 x = (x + k + c_i) ^ d, 设置指数 d = 7
// 计算指数为 7 的乘方
func Pow5(api frontend.API, x frontend.Variable) frontend.Variable {
	x2 := api.Mul(x, x)   // x^2
	x3 := api.Mul(x2, x)  // x^3
	x5 := api.Mul(x2, x3) // x^5
	return x5
}

// 生成轮常量
func RoundConstants() []frontend.Variable {
	rc := make([]frontend.Variable, ROUNDS)

	var seed [32]byte
	seed = sha3.Sum256(seed[:]) // c_0 = Keccak256(0)

	p := fr.Modulus()

	for i := 0; i < ROUNDS; i++ {
		seed = sha3.Sum256(seed[:])
		hashValue := new(big.Int).SetBytes(seed[:])
		rc[i] = new(big.Int).Mod(hashValue, p) 
	}

	return rc
}

// 轮函数实现
func RoundFunction(api frontend.API, x frontend.Variable, key frontend.Variable, rc []frontend.Variable) frontend.Variable {
	state := x

	for i := 0; i < ROUNDS; i++ {
		// x = (x + k + c_i) ^ d
		state = api.Add(state, key, rc[i])
		state = Pow5(api, state)
	}
	return state
}

// CTR 模式下 MiMC 密码电路结构定义
type CTRMiMCCircuit struct {
	Plaintext  [MAX_N]frontend.Variable //明文
	Ciphertext [MAX_N]frontend.Variable //密文
	TextLen    frontend.Variable        //明文实际长度
	Selector   [MAX_N]frontend.Variable //选择器：1 表示有效位，0 表示填充位
	Key        frontend.Variable        //加密密钥
	Nonce      frontend.Variable        //密钥流偏移量（有限域上的随机数）
}

// CTR 模式下 MiMC 密码电路逻辑定义
func (c *CTRMiMCCircuit) Define(api frontend.API) error {

	rc := RoundConstants()

	for i := 0; i < MAX_N; i++ {
		api.AssertIsBoolean(c.Selector[i])

		if i > 0 {
			api.AssertIsLessOrEqual(c.Selector[i], c.Selector[i-1])
		}

		ctr := api.Add(c.Nonce, i)
		ks := RoundFunction(api, ctr, c.Key, rc)

		validcipher := api.Add(c.Plaintext[i], ks)
		expected := api.Mul(c.Selector[i], validcipher)
		api.AssertIsEqual(c.Ciphertext[i], expected)

		padding := api.Sub(1, c.Selector[i])
		api.AssertIsEqual(api.Mul(padding, c.Plaintext[i]), 0)
	}

	return nil
}

func Groth16() {
	// 创建一个 CTRMiMC 实例
	var myCircuit CTRMiMCCircuit

	// 编译电路，生成 R1CS
	r1cs, err := frontend.Compile(ecc.BN254.ScalarField(), r1cs.NewBuilder, &myCircuit)
	if err != nil {
		fmt.Println(err)
		return
	}

	// 设置证明密钥 pk 和验证密钥 vk
	pk, vk, err := groth16.Setup(r1cs)
	if err != nil {
		fmt.Println(err)
		return
	}

	// 创建一个有效的电路实例
	validCircuit := &CTRMiMCCircuit{
		Plaintext:  [MAX_N]frontend.Variable{1, 2, 3, 4, 5},
		Ciphertext: [MAX_N]frontend.Variable{1, 2, 3, 4, 6},
		Key:        19,
		Nonce:      9,
	}

	// 创建 witness
	witness, err := frontend.NewWitness(validCircuit, ecc.BN254.ScalarField())
	if err != nil {
		fmt.Println(err)
		return
	}

	// 生成证明
	proof, err := groth16.Prove(r1cs, pk, witness)
	if err != nil {
		fmt.Println(err)
		return
	}

	// 创建公共见证
	publicWitness, err := witness.Public()
	if err != nil {
		fmt.Println(err)
		return
	}

	// 验证证明
	err = groth16.Verify(proof, vk, publicWitness)
	if err != nil {
		fmt.Println(err)
		return
	} else {
		// 验证成功
		fmt.Printf("Verify sucess ! \n")
	}
}
