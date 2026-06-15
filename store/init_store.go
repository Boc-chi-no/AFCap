package store

import (
	"afcap/log"
	"afcap/setting"
)

func InitStore() *BadgerStore {
	badgerStore, err := NewBadgerStore(setting.Cfg.BadgerDB.Path, setting.Cfg.BadgerDB.WithInMemory)
	if err != nil {
		log.PanicPrint("Failed to initialize BadgerDB: %v", err)
	}
	log.InfoPrint("BadgerDB initialized (inMemory=%v)", setting.Cfg.BadgerDB.WithInMemory)

	return badgerStore
}
