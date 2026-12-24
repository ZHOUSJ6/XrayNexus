package share

import (
	"errors"
	"fmt"
	"strings"
)

// ISO/IEC 18004 Model 2, error correction level L. Short blocks precede
// long blocks. The remainder of data / blocks gives the long block count.
var qrVersions = [...]struct {
	data, blocks, parity int
	alignment            []int
}{
	{},
	{19, 1, 7, nil},
	{34, 1, 10, []int{6, 18}},
	{55, 1, 15, []int{6, 22}},
	{80, 1, 20, []int{6, 26}},
	{108, 1, 26, []int{6, 30}},
	{136, 2, 18, []int{6, 34}},
	{156, 2, 20, []int{6, 22, 38}},
	{194, 2, 24, []int{6, 24, 42}},
	{232, 2, 30, []int{6, 26, 46}},
	{274, 4, 18, []int{6, 28, 50}},
	{324, 4, 20, []int{6, 30, 54}},
	{370, 4, 24, []int{6, 32, 58}},
	{428, 4, 26, []int{6, 34, 62}},
	{461, 4, 30, []int{6, 26, 46, 66}},
	{523, 6, 22, []int{6, 26, 48, 70}},
}

func qrPayload(text string) (int, []byte, error) {
	if len(text) == 0 {
		return 0, nil, errors.New("二维码内容不能为空")
	}
	for v := 1; v < len(qrVersions); v++ {
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		size := qrVersions[v].data
		if len(text) > size-countBits/8-1 {
			continue
		}
		data := make([]byte, size)
		pos := 0
		put := func(val, n int) {
			for i := n - 1; i >= 0; i-- {
				data[pos/8] |= byte(val>>i&1) << (7 - pos%8)
				pos++
			}
		}
		put(4, 4) // Byte mode.
		put(len(text), countBits)
		for i := 0; i < len(text); i++ {
			put(int(text[i]), 8)
		}
		put(0, 4)
		for i := pos / 8; i < size; i++ {
			data[i] = [2]byte{0xec, 0x11}[(i-pos/8)%2]
		}
		return v, data, nil
	}
	return 0, nil, errors.New("二维码内容不能超过 520 字节")
}

// Multiplication in GF(256), with primitive polynomial x^8+x^4+x^3+x^2+1.
func qrMul(a, b byte) byte {
	var c byte
	for b != 0 {
		if b&1 != 0 {
			c ^= a
		}
		high := a & 0x80
		a <<= 1
		if high != 0 {
			a ^= 0x1d
		}
		b >>= 1
	}
	return c
}

func qrInterleave(version int, data []byte) []byte {
	spec := qrVersions[version]
	// Generator is the product of (x + 2^i), highest degree first.
	gen := []byte{1}
	root := byte(1)
	for range spec.parity {
		gen = append(gen, 0)
		for i := len(gen) - 1; i > 0; i-- {
			gen[i] ^= qrMul(gen[i-1], root)
		}
		root = qrMul(root, 2)
	}
	short := spec.data / spec.blocks
	blocks := make([][]byte, spec.blocks)
	for i := range blocks {
		n := short
		if i >= spec.blocks-spec.data%spec.blocks {
			n++
		}
		block := make([]byte, n+spec.parity)
		copy(block, data[:n])
		for j := range n {
			factor := block[j]
			for k, c := range gen {
				block[j+k] ^= qrMul(c, factor)
			}
		}
		copy(block, data[:n])
		blocks[i] = block
		data = data[n:]
	}
	out := make([]byte, 0, spec.data+spec.parity*spec.blocks)
	for j := 0; j <= short; j++ {
		for _, b := range blocks {
			if j < len(b)-spec.parity {
				out = append(out, b[j])
			}
		}
	}
	for j := spec.parity; j > 0; j-- {
		for _, b := range blocks {
			out = append(out, b[len(b)-j])
		}
	}
	return out
}

type qrMatrix struct {
	size        int
	dark, fixed []bool
}

func (q qrMatrix) set(x, y int, dark bool) {
	if x >= 0 && y >= 0 && x < q.size && y < q.size {
		i := y*q.size + x
		q.dark[i], q.fixed[i] = dark, true
	}
}

func qrBCH(value, degree, poly int) int {
	r := value
	for range degree {
		r <<= 1
		if r&(1<<degree) != 0 {
			r ^= poly
		}
	}
	return value<<degree | r
}

func (q qrMatrix) format(mask int) {
	bits := qrBCH(8|mask, 10, 0x537) ^ 0x5412
	bit := func(i int) bool { return bits>>i&1 != 0 }
	for i := range 6 {
		q.set(8, i, bit(i))
	}
	q.set(8, 7, bit(6))
	q.set(8, 8, bit(7))
	q.set(7, 8, bit(8))
	for i := 9; i < 15; i++ {
		q.set(14-i, 8, bit(i))
	}
	for i := range 8 {
		q.set(q.size-1-i, 8, bit(i))
	}
	for i := 8; i < 15; i++ {
		q.set(8, q.size-15+i, bit(i))
	}
	q.set(8, q.size-8, true)
}

func qrBase(v int) qrMatrix {
	n := 4*v + 17
	q := qrMatrix{n, make([]bool, n*n), make([]bool, n*n)}
	for i := range n {
		q.set(6, i, i%2 == 0)
		q.set(i, 6, i%2 == 0)
	}
	// Concentric squares, including white separators around the finders.
	pattern := func(cx, cy, r int) {
		for y := -r; y <= r; y++ {
			for x := -r; x <= r; x++ {
				d := max(x, -x, y, -y)
				q.set(cx+x, cy+y, (r == 4 && d != 2 && d != 4) || (r == 2 && d != 1))
			}
		}
	}
	pattern(3, 3, 4)
	pattern(n-4, 3, 4)
	pattern(3, n-4, 4)
	for _, x := range qrVersions[v].alignment {
		for _, y := range qrVersions[v].alignment {
			if x == 6 && (y == 6 || y == n-7) || y == 6 && x == n-7 {
				continue
			}
			pattern(x, y, 2)
		}
	}
	q.format(0)
	if v >= 7 {
		bits := qrBCH(v, 12, 0x1f25)
		for i := range 18 {
			x, y := n-11+i%3, i/3
			q.set(x, y, bits>>i&1 != 0)
			q.set(y, x, bits>>i&1 != 0)
		}
	}
	return q
}

func qrMask(mask, x, y int) bool {
	switch mask {
	case 0:
		return (x+y)%2 == 0
	case 1:
		return y%2 == 0
	case 2:
		return x%3 == 0
	case 3:
		return (x+y)%3 == 0
	case 4:
		return (y/2+x/3)%2 == 0
	case 5:
		return x*y%2+x*y%3 == 0
	case 6:
		return (x*y%2+x*y%3)%2 == 0
	default:
		return ((x+y)%2+x*y%3)%2 == 0
	}
}

func (q qrMatrix) place(data []byte, mask int) {
	q.format(mask)
	pos := 0
	up := true
	for right := q.size - 1; right > 0; right -= 2 {
		if right == 6 {
			right--
		}
		for row := range q.size {
			y := row
			if up {
				y = q.size - 1 - row
			}
			for x := right; x >= right-1; x-- {
				i := y*q.size + x
				if q.fixed[i] {
					continue
				}
				bit := pos < len(data)*8 && data[pos/8]>>(7-pos%8)&1 != 0
				q.dark[i] = bit != qrMask(mask, x, y)
				pos++
			}
		}
		up = !up
	}
}

func (q qrMatrix) penalty() int {
	n := q.size
	score := 0
	// Runs of five or more modules and finder-like sequences.
	line := func(start, step int) {
		run, bits := 0, 0
		last := false
		for i := range n {
			dark := q.dark[start+i*step]
			if dark != last {
				run = 0
			}
			run++
			last = dark
			if run == 5 {
				score += 3
			} else if run > 5 {
				score++
			}
			bits = (bits << 1) & 0x7ff
			if dark {
				bits++
			}
			if i >= 10 && (bits == 0x05d || bits == 0x5d0) {
				score += 40
			}
		}
	}
	for i := range n {
		line(i*n, 1)
		line(i, n)
	}
	count := 0
	for i, d := range q.dark {
		if d {
			count++
		}
		if i >= n && i%n != 0 && d == q.dark[i-1] && d == q.dark[i-n] && d == q.dark[i-n-1] {
			score += 3
		}
	}
	diff := 20*count - 10*n*n
	return score + 10*(max(diff, -diff)/(n*n))
}

func encodeQR(text string) (qrMatrix, error) {
	v, payload, err := qrPayload(text)
	if err != nil {
		return qrMatrix{}, err
	}
	data := qrInterleave(v, payload)
	q := qrBase(v)
	best, score := 0, 0
	for m := range 8 {
		q.place(data, m)
		if p := q.penalty(); m == 0 || p < score {
			best, score = m, p
		}
	}
	q.place(data, best)
	return q, nil
}

// GenerateQRSVG encodes 1–520 bytes with a four-module quiet zone. Only
// numeric coordinates are emitted, so even untrusted input cannot add markup.
func GenerateQRSVG(text string) (string, error) {
	q, err := encodeQR(text)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges"><rect width="100%%" height="100%%" fill="white"/><path fill="black" d="`, q.size+8, q.size+8)
	for y := range q.size {
		for x := 0; x < q.size; {
			if !q.dark[y*q.size+x] {
				x++
				continue
			}
			start := x
			for x < q.size && q.dark[y*q.size+x] {
				x++
			}
			fmt.Fprintf(&b, "M%d %dh%dv1H%dz", start+4, y+4, x-start, start+4)
		}
	}
	b.WriteString(`"/></svg>`)
	return b.String(), nil
}
