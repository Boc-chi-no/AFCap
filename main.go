//go:generate statik -f -p=fs -src=./static/
//go:generate go fmt ./fs/statik.go

package main

import (
	"afcap/controller"
	"afcap/fs"
	"afcap/log"
	"afcap/service"
	"afcap/setting"
	"afcap/store"
	"time"
)

func main() {
	setting.InitSetting()
	log.InitLog()
	fs.InitFs()
	fs.InitFont()

	badgerStore := store.InitStore()
	defer badgerStore.Close()
	payloadStore := store.NewPayloadStore(badgerStore)
	captchaSvc := service.NewCaptchaService(payloadStore)
	log.InfoPrint("Services initialized")

	controller.InitController(captchaSvc, payloadStore)
	controller.InitRouter()
	controller.RunServer()

	time.Sleep(5 * time.Second)
}
