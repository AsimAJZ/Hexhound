package main

import (
	"embed"
	"log"

	"github.com/wailsapp/wails/v3/pkg/application"
)

//go:embed all:frontend/dist
var assets embed.FS

func init() {
	application.RegisterEvent[ScanProgressEvent]("scan:progress")
}

func main() {
	scanService := &ScanService{}

	app := application.New(application.Options{
		Name:        "HexHound",
		Description: "Static File Risk Scanner",
		Services: []application.Service{
			application.NewService(scanService),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	scanService.app = app

	app.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:            "HexHound — Static Security Scanner",
		Width:            1180,
		Height:           720,
		MinWidth:         960,
		MinHeight:        600,
		BackgroundColour: application.NewRGB(19, 22, 34),
		URL:              "/",
	})

	if err := app.Run(); err != nil {
		log.Fatal(err)
	}
}
