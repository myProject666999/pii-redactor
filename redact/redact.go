// Package redact 提供敏感个人信息脱敏能力。
//
// Vault 对应一段会话：Redact 把原文中的手机号、身份证号、银行卡号
// 替换为 ⟦TYPE_N⟧ 形式的令牌，Restore 把令牌换回原文。
// 令牌只在自己的 Vault 里有意义，不同的 Vault 互相独立。
// Vault 的所有方法都可以被多个 goroutine 并发调用。
package redact

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
)

// 令牌左右括号：数学白方括号。
const (
	leftBracket  = '⟦' // U+27E6
	rightBracket = '⟧' // U+27E7
)

// Kind 是发现项的类型名。
type Kind string

const (
	KindPhone    Kind = "PHONE"
	KindIDCard   Kind = "IDCARD"
	KindBankCard Kind = "BANKCARD"
)

// Finding 是 Redact 发现的一段敏感信息。
// Start 和 End 是按 Unicode 字符（rune）计数的偏移，从 0 开始，End 不含。
// Token 是替换原文的令牌，形如 ⟦PHONE_1⟧。
type Finding struct {
	Type  Kind
	Start int
	End   int
	Token string
}

// String 打印发现项。输出只含类型、偏移和令牌，不含任何原文。
func (f Finding) String() string {
	return fmt.Sprintf("redact.Finding{Type:%s Start:%d End:%d Token:%s}",
		f.Type, f.Start, f.End, f.Token)
}

// GoString 与 String 一致，保证 %#v 也不会泄露原文。
func (f Finding) GoString() string { return f.String() }

// Vault 保存一段会话里令牌与原文的对应关系。
// 必须通过 NewVault 创建，按指针使用，不要拷贝。
type Vault struct {
	mu        sync.RWMutex
	counters  map[Kind]int               // 每种类型的令牌序号（已用到的最大值）
	originals map[Kind]map[string]string // 类型 -> 原文 -> 令牌
	reverse   map[string]string          // 令牌主体（如 "PHONE_1"）-> 原文
}

// NewVault 创建一个空的 Vault。
func NewVault() *Vault {
	return &Vault{
		counters:  make(map[Kind]int),
		originals: make(map[Kind]map[string]string),
		reverse:   make(map[string]string),
	}
}

// String 打印 Vault。输出只含各类令牌的数量，不含任何原文。
func (v *Vault) String() string {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return fmt.Sprintf("redact.Vault{PHONE:%d IDCARD:%d BANKCARD:%d}",
		v.counters[KindPhone], v.counters[KindIDCard], v.counters[KindBankCard])
}

// GoString 与 String 一致，保证 %#v 也不会泄露原文。
func (v *Vault) GoString() string { return v.String() }

// tokenFor 返回原文对应的令牌，首次出现时按类型分配下一个序号。
// 调用时必须已持有写锁。
func (v *Vault) tokenFor(kind Kind, original string) string {
	if m := v.originals[kind]; m != nil {
		if tok, ok := m[original]; ok {
			return tok
		}
	}
	v.counters[kind]++
	n := v.counters[kind]
	tok := string(leftBracket) + string(kind) + "_" + strconv.Itoa(n) + string(rightBracket)
	if v.originals[kind] == nil {
		v.originals[kind] = make(map[string]string)
	}
	v.originals[kind][original] = tok
	v.reverse[string(kind)+"_"+strconv.Itoa(n)] = original
	return tok
}

// Redact 扫描 text，把识别出的敏感信息替换为令牌，
// 返回脱敏后的文本和按位置排列的发现列表。
// 空字符串得到空字符串和空列表。
//
// 每次调用整体是不可拆分的一步：并发调用等价于按某个先后次序依次执行。
func (v *Vault) Redact(text string) (string, []Finding) {
	v.mu.Lock()
	defer v.mu.Unlock()

	rs := []rune(text)
	findings := make([]Finding, 0)

	i := 0
	for i < len(rs) {
		if !isDigit(rs[i]) {
			i++
			continue
		}
		// 取一段连续的 ASCII 数字。
		j := i
		for j < len(rs) && isDigit(rs[j]) {
			j++
		}
		end := j
		hasX := false
		// 十七位数字后紧跟 X 或 x 时，字母也算进这一段。
		if j-i == 17 && j < len(rs) && (rs[j] == 'X' || rs[j] == 'x') {
			end = j + 1
			hasX = true
		}
		if kind, start, ok := classify(rs, i, end, hasX); ok {
			original := string(rs[start:end])
			findings = append(findings, Finding{
				Type:  kind,
				Start: start,
				End:   end,
				Token: v.tokenFor(kind, original),
			})
		}
		i = end
	}

	// 拼装输出：发现项换成令牌，其余文本里的 ⟦ 写成两个。
	var b strings.Builder
	b.Grow(len(text))
	cur := 0
	for _, f := range findings {
		writeEscaped(&b, rs[cur:f.Start])
		b.WriteString(f.Token)
		cur = f.End
	}
	writeEscaped(&b, rs[cur:])
	return b.String(), findings
}

// Restore 把 text 中本 Vault 认识的令牌换回原文。
// 自左向右扫描：连续两个 ⟦ 还原为一个；完整的已知令牌换回原文；
// 不认识的令牌和落单的括号字符保持原样。换回的原文不再参与后面的扫描。
func (v *Vault) Restore(text string) string {
	v.mu.RLock()
	defer v.mu.RUnlock()

	rs := []rune(text)
	var b strings.Builder
	b.Grow(len(text))

	i := 0
	for i < len(rs) {
		if rs[i] != leftBracket {
			b.WriteRune(rs[i])
			i++
			continue
		}
		// 连续两个左括号还原为一个。
		if i+1 < len(rs) && rs[i+1] == leftBracket {
			b.WriteRune(leftBracket)
			i += 2
			continue
		}
		// 尝试解析完整的令牌 ⟦TYPE_N⟧。
		if tok, next, ok := parseToken(rs, i); ok {
			if original, known := v.reverse[tok]; known {
				b.WriteString(original)
			} else {
				// 不认识的令牌保持原样。
				b.WriteString(string(rs[i:next]))
			}
			i = next
			continue
		}
		// 落单的左括号保持原样。
		b.WriteRune(leftBracket)
		i++
	}
	return b.String()
}

// parseToken 在 rs[i] == '⟦' 处尝试解析 ⟦TYPE_N⟧。
// 成功时返回令牌主体（如 "PHONE_1"）和令牌之后的位置。
func parseToken(rs []rune, i int) (string, int, bool) {
	j := i + 1
	for j < len(rs) && rs[j] >= 'A' && rs[j] <= 'Z' {
		j++
	}
	if j == i+1 || j >= len(rs) || rs[j] != '_' {
		return "", 0, false
	}
	k := j + 1
	for k < len(rs) && isDigit(rs[k]) {
		k++
	}
	if k == j+1 || k >= len(rs) || rs[k] != rightBracket {
		return "", 0, false
	}
	return string(rs[i+1 : k]), k + 1, true
}

// writeEscaped 把一段原文写入 b，⟦ 写成连续两个。
func writeEscaped(b *strings.Builder, rs []rune) {
	for _, r := range rs {
		if r == leftBracket {
			b.WriteRune(leftBracket)
		}
		b.WriteRune(r)
	}
}

func isDigit(r rune) bool { return r >= '0' && r <= '9' }

// isSeparator 是词语与数字段之间允许的唯一间隔字符：
// 全角冒号、半角冒号或空格。
func isSeparator(r rune) bool { return r == '：' || r == ':' || r == ' ' }

// 订单类词语：数字段紧挨这些词时，手机号和银行卡号都不算。
var orderWords = []string{"订单号", "单号", "流水号", "运单号", "工号", "编号"}

// 卡号词语：数字段紧挨“卡号”时，13 到 19 位直接算银行卡，不看 Luhn。
var cardWords = []string{"卡号"}

// wordBefore 判断 rs[:k] 结尾处（允许隔一个分隔字符）是否出现 words 之一。
func wordBefore(rs []rune, k int, words []string) bool {
	end := k
	if end > 0 && isSeparator(rs[end-1]) {
		end--
	}
	for _, w := range words {
		wr := []rune(w)
		if end-len(wr) >= 0 && string(rs[end-len(wr):end]) == w {
			return true
		}
	}
	return false
}

// plus86Start 判断数字段前面是否紧挨 +86（中间可以隔一个空格），
// 是则返回加号的位置，否则返回 -1。
func plus86Start(rs []rune, i int) int {
	if i >= 3 && rs[i-3] == '+' && rs[i-2] == '8' && rs[i-1] == '6' {
		return i - 3
	}
	if i >= 4 && rs[i-4] == '+' && rs[i-3] == '8' && rs[i-2] == '6' && rs[i-1] == ' ' {
		return i - 4
	}
	return -1
}

// classify 判定位于 rs[i:end] 的数字段（hasX 表示末位是 X/x）。
// 返回类型、发现项的起点（可能因 +86 前缀而早于 i）和是否识别。
func classify(rs []rune, i, end int, hasX bool) (Kind, int, bool) {
	n := end - i
	run := rs[i:end]

	if hasX {
		// 含字母的段只可能是身份证，不可能是银行卡或手机号。
		if validIDCard(run) {
			return KindIDCard, i, true
		}
		return "", 0, false
	}

	// 十八位纯数字：满足身份证规则时一律按身份证处理，不论前面是什么词。
	if n == 18 && validIDCard(run) {
		return KindIDCard, i, true
	}

	// 手机号：十一位，1 开头，第二位 3 到 9。
	if n == 11 && run[0] == '1' && run[1] >= '3' && run[1] <= '9' {
		start := i
		if p := plus86Start(rs, i); p >= 0 {
			start = p // +86 一并算进范围，起点落在加号上
		}
		// 前置词语从 +86 之前算起。
		if wordBefore(rs, start, orderWords) {
			return "", 0, false
		}
		return KindPhone, start, true
	}

	// 银行卡号：13 到 19 位。
	if n >= 13 && n <= 19 {
		if wordBefore(rs, i, orderWords) {
			return "", 0, false
		}
		if wordBefore(rs, i, cardWords) || luhnValid(run) {
			return KindBankCard, i, true
		}
	}
	return "", 0, false
}

// 身份证校验位：前十七位的权重，以及余数 0 到 10 对应的校验字符。
var idWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}
var idCheckChars = [11]byte{'1', '0', 'X', '9', '8', '7', '6', '5', '4', '3', '2'}

// validIDCard 判定十八位字符串是否是合法身份证号：
// 前十七位是数字，第 7 到 14 位是 1900 至 2099 年间真实存在的公历日期，
// 校验位按加权取模计算（末位小写 x 也接受）。
func validIDCard(run []rune) bool {
	if len(run) != 18 {
		return false
	}
	for k := 0; k < 17; k++ {
		if !isDigit(run[k]) {
			return false
		}
	}
	last := run[17]
	if !isDigit(last) && last != 'X' && last != 'x' {
		return false
	}
	year := num4(run[6:10])
	month := num2(run[10:12])
	day := num2(run[12:14])
	if year < 1900 || year > 2099 {
		return false
	}
	if month < 1 || month > 12 {
		return false
	}
	if day < 1 || day > daysInMonth(year, month) {
		return false
	}
	sum := 0
	for k := 0; k < 17; k++ {
		sum += int(run[k]-'0') * idWeights[k]
	}
	expect := idCheckChars[sum%11]
	if expect == 'X' {
		return last == 'X' || last == 'x'
	}
	return last == rune(expect)
}

func num2(rs []rune) int { return int(rs[0]-'0')*10 + int(rs[1]-'0') }

func num4(rs []rune) int {
	return int(rs[0]-'0')*1000 + int(rs[1]-'0')*100 + int(rs[2]-'0')*10 + int(rs[3]-'0')
}

func daysInMonth(year, month int) int {
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return 31
	case 4, 6, 9, 11:
		return 30
	}
	// 二月
	if year%4 == 0 && (year%100 != 0 || year%400 == 0) {
		return 29
	}
	return 28
}

// luhnValid 做 Luhn 校验：从右往左每隔一位的数字乘 2、
// 大于 9 时减 9，全部数位之和能被 10 整除。
func luhnValid(run []rune) bool {
	sum := 0
	for k := 0; k < len(run); k++ {
		d := int(run[len(run)-1-k] - '0')
		if k%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
	}
	return sum%10 == 0
}
