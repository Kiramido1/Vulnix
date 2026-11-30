module example.com/shop

go 1.21

require (
	github.com/gin-gonic/gin v1.9.1
	github.com/old/lib v2.0.0+incompatible
	golang.org/x/crypto v0.14.0 // indirect
	example.com/forked v1.0.0
	example.com/local v0.0.0
)

require github.com/stretchr/testify v1.8.4

replace example.com/forked => github.com/acme/forked v1.0.1

replace example.com/local => ../local
