package main

import (
	"errors"
	"log"
	"os"
)

func main() {
	log.SetOutput(os.Stdout)
	config, err := loadServerConfigFromProcess()
	if errors.Is(err, errHelpRequested) {
		return
	}
	if err != nil {
		log.Fatal(err)
	}
	runServer(config)
}
