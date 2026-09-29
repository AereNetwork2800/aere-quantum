// Fixtura negativa Go: niciun import criptografic.
package fixturi

/*
import "crypto/md5"
*/

// md5.Sum(data) intr-un comentariu nu e o folosire.
func Nimic() string {
	return "crypto/rsa rsa.GenerateKey(rand.Reader, 1024)"
}
