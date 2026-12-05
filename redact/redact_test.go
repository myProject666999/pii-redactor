package redact

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

// checkFindings 逐项比对发现列表。
func checkFindings(t *testing.T, got []Finding, want []Finding) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("findings len = %d, want %d\ngot:  %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("findings[%d] = %v, want %v", i, got[i], want[i])
		}
	}
}

// 验收主例：工单整行。
func TestTicketLine(t *testing.T) {
	v := NewVault()
	in := "手机13800138000，备用+86 13900139000，订单号13800138001，身份证110105199003070025，卡号6222020000123450"
	out, fs := v.Redact(in)
	want := "手机⟦PHONE_1⟧，备用⟦PHONE_2⟧，订单号13800138001，身份证⟦IDCARD_1⟧，卡号⟦BANKCARD_1⟧"
	if out != want {
		t.Errorf("redacted =\n%q\nwant\n%q", out, want)
	}
	checkFindings(t, fs, []Finding{
		{KindPhone, 2, 13, "⟦PHONE_1⟧"},
		{KindPhone, 16, 31, "⟦PHONE_2⟧"}, // 含 +86 和空格，起点在加号上
		{KindIDCard, 50, 68, "⟦IDCARD_1⟧"},
		{KindBankCard, 71, 87, "⟦BANKCARD_1⟧"}, // 卡号二字在前，不看 Luhn
	})
	if got := v.Restore(out); got != in {
		t.Errorf("Restore(Redact) = %q, want %q", got, in)
	}
}

func TestEmpty(t *testing.T) {
	v := NewVault()
	out, fs := v.Redact("")
	if out != "" {
		t.Errorf("out = %q, want empty", out)
	}
	if fs == nil || len(fs) != 0 {
		t.Errorf("findings = %v, want empty non-nil list", fs)
	}
	if got := v.Restore(""); got != "" {
		t.Errorf("Restore(\"\") = %q", got)
	}
}

// 十二位数字整体不合格，里面的十一位不会被单独取出。
func TestTwelveDigitRun(t *testing.T) {
	v := NewVault()
	out, fs := v.Redact("138001380001和13800138000")
	want := "138001380001和⟦PHONE_1⟧"
	if out != want {
		t.Errorf("redacted = %q, want %q", out, want)
	}
	checkFindings(t, fs, []Finding{{KindPhone, 13, 24, "⟦PHONE_1⟧"}})
}

// 同时满足身份证规则和 Luhn 的十八位数字按身份证处理。
func TestIDCardBeatsLuhn(t *testing.T) {
	v := NewVault()
	_, fs := v.Redact("110105199003070068")
	checkFindings(t, fs, []Finding{{KindIDCard, 0, 18, "⟦IDCARD_1⟧"}})
}

// 校验位不对也不满足 Luhn：单独不识别，前面加“卡号”成为银行卡。
func TestCardWordSkipsLuhn(t *testing.T) {
	v := NewVault()
	out, fs := v.Redact("110105199003070026")
	if len(fs) != 0 {
		t.Errorf("alone: got %v, want no findings (%q)", fs, out)
	}
	v2 := NewVault()
	out2, fs2 := v2.Redact("卡号110105199003070026")
	if out2 != "卡号⟦BANKCARD_1⟧" {
		t.Errorf("redacted = %q", out2)
	}
	checkFindings(t, fs2, []Finding{{KindBankCard, 2, 20, "⟦BANKCARD_1⟧"}})
}

// Luhn 边界：6222020000123450 不通过，6222020000123452 通过。
func TestLuhn(t *testing.T) {
	v := NewVault()
	if out, fs := v.Redact("6222020000123450"); len(fs) != 0 {
		t.Errorf("...450: got %v (%q), want nothing", fs, out)
	}
	out, fs := v.Redact("6222020000123452")
	if out != "⟦BANKCARD_1⟧" {
		t.Errorf("...452: redacted = %q", out)
	}
	checkFindings(t, fs, []Finding{{KindBankCard, 0, 16, "⟦BANKCARD_1⟧"}})
}

// 相同原文同一令牌；工号后面的不识别。
func TestSameTokenAndWorkerID(t *testing.T) {
	v := NewVault()
	in := "13800138000和13800138000，工号：13800138002"
	out, fs := v.Redact(in)
	want := "⟦PHONE_1⟧和⟦PHONE_1⟧，工号：13800138002"
	if out != want {
		t.Errorf("redacted = %q, want %q", out, want)
	}
	checkFindings(t, fs, []Finding{
		{KindPhone, 0, 11, "⟦PHONE_1⟧"},
		{KindPhone, 12, 23, "⟦PHONE_1⟧"},
	})
}

// 原文里的左括号写成两个，还原后与原文一致。
func TestBracketEscape(t *testing.T) {
	v := NewVault()
	in := "⟦PHONE_1⟧ 13800138000"
	out, _ := v.Redact(in)
	want := "⟦⟦PHONE_1⟧ ⟦PHONE_1⟧"
	if out != want {
		t.Errorf("redacted = %q, want %q", out, want)
	}
	if got := v.Restore(out); got != in {
		t.Errorf("Restore = %q, want %q", got, in)
	}
}

// 两个 Vault 互不干扰，令牌只在自己的 Vault 里有意义。
func TestVaultIndependence(t *testing.T) {
	a, b := NewVault(), NewVault()
	outA, _ := a.Redact("13800138000")
	outB, _ := b.Redact("13900139000")
	if outA != "⟦PHONE_1⟧" || outB != "⟦PHONE_1⟧" {
		t.Fatalf("outA=%q outB=%q", outA, outB)
	}
	if got := b.Restore(outA); got != "13900139000" {
		t.Errorf("b.Restore(a 的产出) = %q, want 13900139000", got)
	}
	if got := a.Restore(outA); got != "13800138000" {
		t.Errorf("a.Restore = %q, want 13800138000", got)
	}
}

// 卡号 + 手机号：这一段只有十一位，轮不到银行卡规则，手机号照常识别。
func TestCardWordWithPhone(t *testing.T) {
	v := NewVault()
	out, fs := v.Redact("卡号+86 13800138000")
	if out != "卡号⟦PHONE_1⟧" {
		t.Errorf("redacted = %q", out)
	}
	checkFindings(t, fs, []Finding{{KindPhone, 2, 17, "⟦PHONE_1⟧"}})
}

// 不存在的 13 月：不是身份证；订单号在前不识别；单独或卡号在前是银行卡。
func TestInvalidMonthButLuhn(t *testing.T) {
	v := NewVault()
	if out, fs := v.Redact("订单号110105199013071114"); len(fs) != 0 {
		t.Errorf("订单号前缀: got %v (%q), want nothing", fs, out)
	}
	if _, fs := v.Redact("110105199013071114"); len(fs) != 1 || fs[0].Type != KindBankCard {
		t.Errorf("单独: got %v, want one BANKCARD", fs)
	}
	v2 := NewVault()
	out, fs := v2.Redact("卡号110105199013071114")
	if out != "卡号⟦BANKCARD_1⟧" {
		t.Errorf("卡号前缀: redacted = %q", out)
	}
	checkFindings(t, fs, []Finding{{KindBankCard, 2, 20, "⟦BANKCARD_1⟧"}})
}

// 以 X 结尾的段含字母，校验位又错，前面有卡号二字也不是银行卡。
func TestCardWordWithXRun(t *testing.T) {
	v := NewVault()
	if out, fs := v.Redact("卡号11010519900307002X"); len(fs) != 0 {
		t.Errorf("got %v (%q), want nothing", fs, out)
	}
}

// 全角数字把一段截成两段，两段都不够格。
func TestFullWidthDigit(t *testing.T) {
	v := NewVault()
	in := "1380013８000"
	out, fs := v.Redact(in)
	if len(fs) != 0 || out != in {
		t.Errorf("got %v (%q), want nothing", fs, out)
	}
}

// 大写 X 与小写 x 结尾是两个不同的令牌。
func TestIDCardXAndXLower(t *testing.T) {
	v := NewVault()
	out, fs := v.Redact("11010519491231002X，11010519491231002x")
	want := "⟦IDCARD_1⟧，⟦IDCARD_2⟧"
	if out != want {
		t.Errorf("redacted = %q, want %q", out, want)
	}
	checkFindings(t, fs, []Finding{
		{KindIDCard, 0, 18, "⟦IDCARD_1⟧"},
		{KindIDCard, 19, 37, "⟦IDCARD_2⟧"},
	})
}

// 订单类词语：手机号和银行卡号都不算，身份证号不受影响。
func TestOrderWords(t *testing.T) {
	suppressed := []string{
		"订单号13800138000",
		"订单号：13800138000",
		"订单号:13800138000",
		"订单号 13800138000",
		"单号13800138000",
		"流水号：13800138000",
		"运单号 13800138000",
		"工号：13800138002",
		"编号：6222020000123452", // Luhn 合法也被压掉
		"订单号+86 13800138000",  // 前置词语从 +86 之前算起
		"订单号+8613800138000",
	}
	for _, in := range suppressed {
		v := NewVault()
		if out, fs := v.Redact(in); len(fs) != 0 {
			t.Errorf("%q: got %v (%q), want nothing", in, fs, out)
		}
	}
	// 身份证号不受订单类词语影响。
	v := NewVault()
	_, fs := v.Redact("订单号110105199003070025")
	checkFindings(t, fs, []Finding{{KindIDCard, 3, 21, "⟦IDCARD_1⟧"}})
	// 其他词语不压制。
	v2 := NewVault()
	if _, fs := v2.Redact("电话：13800138000"); len(fs) != 1 {
		t.Errorf("电话前缀: got %v, want one finding", fs)
	}
}

// 卡号二字：13 到 19 位直接算银行卡，允许冒号或空格间隔。
func TestCardWordSeparators(t *testing.T) {
	for _, in := range []string{"卡号6222020000123450", "卡号：6222020000123450", "卡号:6222020000123450", "卡号 6222020000123450"} {
		v := NewVault()
		_, fs := v.Redact(in)
		if len(fs) != 1 || fs[0].Type != KindBankCard {
			t.Errorf("%q: got %v, want one BANKCARD", in, fs)
		}
	}
}

// 银行卡长度边界：12 位和 20 位不识别，13 位和 19 位识别。
func TestBankCardLengths(t *testing.T) {
	cases := []struct {
		in   string
		want bool
	}{
		{"400071111118", false},         // 12 位，Luhn 合法也不识别
		{"4000711111118", true},         // 13 位
		{"4000711111111111119", true},   // 19 位
		{"40007111111111111116", false}, // 20 位
	}
	for _, c := range cases {
		v := NewVault()
		_, fs := v.Redact(c.in)
		if got := len(fs) == 1; got != c.want {
			t.Errorf("%q: recognized = %v, want %v", c.in, got, c.want)
		}
	}
}

// 分别脱敏后拼接，还原仍正确。
func TestPriceBracket(t *testing.T) {
	v := NewVault()
	out1, _ := v.Redact("价格⟦")
	out2, _ := v.Redact("13800138000")
	joined := out1 + out2
	if joined != "价格⟦⟦⟦PHONE_1⟧" {
		t.Fatalf("joined = %q", joined)
	}
	if got := v.Restore(joined); got != "价格⟦13800138000" {
		t.Errorf("Restore = %q, want %q", got, "价格⟦13800138000")
	}
}

// 一万项手机号：偏移按字符计，令牌都是 PHONE_1。
func TestTenThousandPhones(t *testing.T) {
	v := NewVault()
	in := strings.Repeat("13800138000,", 9999) + "13800138000"
	if len([]rune(in)) != 119999 {
		t.Fatalf("input length = %d", len([]rune(in)))
	}
	_, fs := v.Redact(in)
	if len(fs) != 10000 {
		t.Fatalf("findings = %d, want 10000", len(fs))
	}
	for i, f := range fs {
		if f.Token != "⟦PHONE_1⟧" {
			t.Fatalf("findings[%d].Token = %q", i, f.Token)
		}
	}
	if fs[0].Start != 0 || fs[0].End != 11 {
		t.Errorf("first = %d..%d", fs[0].Start, fs[0].End)
	}
	last := fs[len(fs)-1]
	if last.Start != 119988 || last.End != 119999 {
		t.Errorf("last = %d..%d", last.Start, last.End)
	}
}

// 五万个数字 0 连成一段：不识别，也不得崩溃。
func TestHugeDigitRun(t *testing.T) {
	v := NewVault()
	in := strings.Repeat("0", 50000)
	out, fs := v.Redact(in)
	if len(fs) != 0 || out != in {
		t.Errorf("got %d findings", len(fs))
	}
}

// 并发：两次同时调用等价于某个先后次序，令牌不跳号不重复。
func TestConcurrentRedact(t *testing.T) {
	textA := "甲13800138001和13800138002"
	textB := "乙13800138002和13800138003"
	// 先甲后乙 / 先乙后甲两种合法结果。
	type pair struct{ a, b string }
	valid := map[pair]bool{
		{"甲⟦PHONE_1⟧和⟦PHONE_2⟧", "乙⟦PHONE_2⟧和⟦PHONE_3⟧"}: true,
		{"甲⟦PHONE_3⟧和⟦PHONE_1⟧", "乙⟦PHONE_1⟧和⟦PHONE_2⟧"}: true,
	}
	for round := 0; round < 300; round++ {
		v := NewVault()
		var wg sync.WaitGroup
		start := make(chan struct{})
		var outA, outB string
		var fsA, fsB []Finding
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			outA, fsA = v.Redact(textA)
		}()
		go func() {
			defer wg.Done()
			<-start
			outB, fsB = v.Redact(textB)
		}()
		close(start)
		wg.Wait()
		if !valid[pair{outA, outB}] {
			t.Fatalf("round %d: outA=%q outB=%q, 不在两种合法结果之内", round, outA, outB)
		}
		if len(fsA) != 2 || len(fsB) != 2 {
			t.Fatalf("round %d: fsA=%v fsB=%v", round, fsA, fsB)
		}
		// 各自还原必须逐字回到原文。
		if got := v.Restore(outA); got != textA {
			t.Fatalf("round %d: Restore(outA) = %q", round, got)
		}
		if got := v.Restore(outB); got != textB {
			t.Fatalf("round %d: Restore(outB) = %q", round, got)
		}
	}
}

// Restore 对任意输入的规则：未知令牌、落单括号保持原样。
func TestRestoreEdgeCases(t *testing.T) {
	v := NewVault()
	v.Redact("13800138000") // 让 PHONE_1 有主
	cases := map[string]string{
		"⟦PHONE_1⟧":          "13800138000", // 认识的令牌
		"⟦PHONE_9⟧":          "⟦PHONE_9⟧",   // 不认识的令牌保持原样
		"⟦IDCARD_1⟧":         "⟦IDCARD_1⟧",  // 别的类型没分配过
		"⟦":                  "⟦",
		"⟧":                  "⟧",
		"⟦⟦":                 "⟦",
		"⟦⟦⟦":                "⟦⟦",
		"a⟦b":                "a⟦b",
		"⟦PHONE_1":           "⟦PHONE_1",  // 缺右括号
		"⟦phone_1⟧":          "⟦phone_1⟧", // 小写构不成令牌
		"⟦PHONE_1⟧⟦PHONE_9⟧": "13800138000⟦PHONE_9⟧",
	}
	for in, want := range cases {
		if got := v.Restore(in); got != want {
			t.Errorf("Restore(%q) = %q, want %q", in, got, want)
		}
	}
}

// 对任何输入，Restore 作用在 Redact 的输出上都要逐字还原。
func TestRoundTrip(t *testing.T) {
	v := NewVault()
	inputs := []string{
		"", "⟦", "⟧", "⟦⟦", "⟦⟦⟦", "⟦⟧", "a⟦b⟧c", "⟦PHONE_1⟧", "⟦⟦PHONE_1⟧⟧",
		"⟦13800138000⟧", "⟦⟦13800138000", "手机13800138000⟦",
		"+86 13800138000", "+8613800138000", "订单号：13800138000",
		"卡号6222020000123450", "110105199003070025", "6222020000123452",
		"⟦PHONE_9⟧ 13800138000 ⟦IDCARD_2⟧",
		"混合⟦文本⟧和13800138000还有⟦⟦括号",
	}
	for _, in := range inputs {
		out, _ := v.Redact(in)
		if got := v.Restore(out); got != in {
			t.Errorf("Restore(Redact(%q)) = %q (中间态 %q)", in, got, out)
		}
	}
}

// 只含括号字符的文本也要逐字还原。
func TestRoundTripBracketsOnly(t *testing.T) {
	v := NewVault()
	for n := 0; n < 8; n++ {
		in := strings.Repeat("⟦", n) + strings.Repeat("⟧", n)
		out, _ := v.Redact(in)
		if got := v.Restore(out); got != in {
			t.Errorf("n=%d: Restore(Redact(%q)) = %q", n, in, got)
		}
	}
}

// fmt 打印 Vault 和发现项不得含有任何一段原文。
func TestPrintNoLeak(t *testing.T) {
	v := NewVault()
	secrets := []string{"13800138000", "13900139000", "110105199003070025", "6222020000123450"}
	in := "手机13800138000，备用+86 13900139000，身份证110105199003070025，卡号6222020000123450"
	_, fs := v.Redact(in)

	printed := []string{
		fmt.Sprintf("%v", v),
		fmt.Sprintf("%s", v),
		fmt.Sprintf("%#v", v),
		fmt.Sprintf("%v", fs),
	}
	for _, f := range fs {
		printed = append(printed,
			fmt.Sprintf("%v", f), fmt.Sprintf("%s", f), fmt.Sprintf("%#v", f))
	}
	for _, p := range printed {
		for _, s := range secrets {
			if strings.Contains(p, s) {
				t.Errorf("打印结果 %q 含有原文 %q", p, s)
			}
		}
	}
	// 顺带确认打印内容确实包含应有的人读信息。
	if !strings.Contains(fmt.Sprintf("%v", fs[0]), "PHONE") {
		t.Errorf("finding 打印缺少类型: %v", fs[0])
	}
}
