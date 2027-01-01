package main

import (
	"github.com/moeghifar/shinkai/cmd"
	"github.com/moeghifar/shinkai/config"
)

// AppVersion is injected at build time:
//
// go build -ldflags "-X main.AppVersion=$(git describe --tags --always)" -o shinkai .
var AppVersion string = "local"

func main() {
	conf := config.Load()
	conf.AppVersion = AppVersion
	cmd.Init(conf)
}
