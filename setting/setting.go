package setting

import (
	"afcap/lib/tool"
	"afcap/model"
	"fmt"
	"os"

	"github.com/fatih/color"
	"github.com/go-ini/ini"
	"github.com/rakyll/statik/fs"
)

var Cfg model.Config

func InitSetting() {
	var err error

	if !tool.FileExist("./app.ini") {
		sfs, _ := fs.New()
		settingBytes, _ := fs.ReadFile(sfs, "/resources/app.ini")
		w, _ := os.OpenFile("./app.ini", os.O_WRONLY|os.O_CREATE, 0600)
		_, _ = w.Write(settingBytes)
		_ = w.Close()
		color.Set(color.FgYellow)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[WARN]  [%s] The configuration file does not exist and has been automatically generated\n", tool.Now())
	}

	cfgFile, err := ini.Load("app.ini")
	if err != nil {
		color.Set(color.FgMagenta)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[PANIC]  [%s] Fail to Load \u2018app.ini\u2019: %s\n", tool.Now(), err)
		os.Exit(0)
	}
	err = cfgFile.MapTo(&Cfg)
	if err != nil {
		color.Set(color.FgMagenta)
		defer color.Unset()
		_, _ = fmt.Fprintf(os.Stdout, "[PANIC]  [%s] Fail to Map \u2018app.ini\u2019: %s\n", tool.Now(), err)
		os.Exit(0)
	}
}
