package fs

import (
	"afcap/log"
	"net/http"

	"github.com/golang/freetype"
	"github.com/golang/freetype/truetype"
	"github.com/rakyll/statik/fs"
)

var StatikFS http.FileSystem
var CaptchaFont *truetype.Font

func InitFs() {
	var err error
	StatikFS, err = fs.New()

	if err != nil {
		log.PanicPrint("Init StatikFS failed", err)
	}
}

func InitFont() {
	fontBytes, err := fs.ReadFile(StatikFS, "/resources/arphic.ttf")

	if err != nil {
		log.PanicPrint("Init Font File failed", err)
	}

	CaptchaFont, err = freetype.ParseFont(fontBytes)
	if err != nil {
		log.PanicPrint("Init Font failed", err)
	}
}
