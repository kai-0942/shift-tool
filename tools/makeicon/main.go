// アイコン (icon.ico) を生成する。バイナリをリポジトリに入れないため。
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"os"
)

func main() {
	out := "src/icon.ico"
	if len(os.Args) > 1 {
		out = os.Args[1]
	}
	img := image.NewRGBA(image.Rect(0, 0, 256, 256))
	blue := color.RGBA{47, 85, 151, 255}
	white := color.RGBA{255, 255, 255, 255}
	gray := color.RGBA{90, 90, 90, 255}
	light := color.RGBA{120, 150, 190, 255}
	red := color.RGBA{176, 42, 42, 255}
	rect := func(x0, y0, x1, y1 int, c color.RGBA) {
		for y := y0; y < y1; y++ {
			for x := x0; x < x1; x++ {
				img.Set(x, y, c)
			}
		}
	}
	rect(18, 28, 238, 238, white)
	rect(18, 28, 238, 38, blue)
	rect(18, 228, 238, 238, blue)
	rect(18, 28, 28, 238, blue)
	rect(228, 28, 238, 238, blue)
	rect(28, 38, 228, 92, blue)
	rect(55, 12, 73, 52, gray)
	rect(183, 12, 201, 52, gray)
	for row := 0; row < 3; row++ {
		for col := 0; col < 4; col++ {
			c := light
			if row == 1 && col == 2 {
				c = red
			}
			x := 48 + col*44
			y := 116 + row*40
			rect(x, y, x+28, y+24, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		panic(err)
	}
	pngBytes := buf.Bytes()
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{0, 1, 1})
	ico.Write([]byte{0, 0, 0, 0})
	_ = binary.Write(&ico, binary.LittleEndian, []uint16{1, 32})
	_ = binary.Write(&ico, binary.LittleEndian, uint32(len(pngBytes)))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(6+16))
	ico.Write(pngBytes)
	if err := os.WriteFile(out, ico.Bytes(), 0644); err != nil {
		panic(err)
	}
}
