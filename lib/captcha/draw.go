package captcha

import (
	"image"

	"github.com/llgcode/draw2d"
	"github.com/llgcode/draw2d/draw2dimg"
)

// graphicContext wraps draw2dimg.GraphicContext for drawing operations.
type graphicContext = draw2dimg.GraphicContext

// newGraphicContext creates a new graphic context from an image.
func newGraphicContext(img *image.RGBA) *graphicContext {
	return draw2dimg.NewGraphicContext(img)
}

// NewFolderFontCache creates a font cache from a folder containing .ttf files.
func NewFolderFontCache(folder string) draw2d.FontCache {
	return draw2d.NewSyncFolderFontCache(folder)
}
