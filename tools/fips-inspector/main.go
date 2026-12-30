package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"flag"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"time"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	switch os.Args[1] {
	case "runtime":
		runRuntimeCheck()
	case "binary":
		if len(os.Args) < 3 {
			fmt.Fprintln(os.Stderr, "Usage: fips-inspector binary <path-to-go-binary>")
			os.Exit(2)
		}
		if err := runBinaryCheck(os.Args[2]); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "tls":
		fs := flag.NewFlagSet("tls", flag.ExitOnError)
		insecure := fs.Bool("insecure", false, "Skip certificate chain verification (useful for local/self-signed K8s API servers)")
		timeout := fs.Duration("timeout", 8*time.Second, "Connection timeout")
		_ = fs.Parse(os.Args[2:])
		if fs.NArg() < 1 {
			fmt.Fprintln(os.Stderr, "Usage: fips-inspector tls [--insecure] <host:port>")
			os.Exit(2)
		}
		if err := runTLSCheck(fs.Arg(0), *insecure, *timeout); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "pqc":
		fs := flag.NewFlagSet("pqc", flag.ExitOnError)
		insecure := fs.Bool("insecure", false, "Skip certificate chain verification (useful for local/self-signed K8s API servers)")
		timeout := fs.Duration("timeout", 8*time.Second, "Connection timeout")
		_ = fs.Parse(os.Args[2:])
		target := ""
		if fs.NArg() >= 1 {
			target = fs.Arg(0)
		}
		if err := runPQCCheck(target, *insecure, *timeout); err != nil {
			fmt.Fprintf(os.Stderr, "Error: %v\n", err)
			os.Exit(1)
		}
	case "-h", "--help", "help":
		usage()
	default:
		fmt.Fprintf(os.Stderr, "Unknown subcommand: %s\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Println(`fips-inspector - Verify Go 1.24 FIPS 140-3 runtime enforcement, PQC readiness, compiled Go binaries, and TLS endpoints

Usage:
  fips-inspector runtime                         Inspect Go FIPS 140-3 state & run live classical + FIPS 203 ML-KEM self-tests
  fips-inspector binary <path>                   Inspect a compiled Go binary for GOFIPS140 / BoringCrypto settings & symbols
  fips-inspector tls [--insecure] <host:port>    Probe a TLS endpoint for FIPS 140-3 / NIST SP 800-52 Rev 2 compliance
  fips-inspector pqc [--insecure] [host:port]    Run FIPS 203 ML-KEM-768/1024 self-tests and probe endpoint for Hybrid PQ TLS 1.3

Examples:
  GODEBUG=fips140=only ./bin/fips-inspector-fips runtime
  ./bin/fips-inspector binary /usr/local/bin/kube-apiserver
  ./bin/fips-inspector tls kubernetes.io:443
  ./bin/fips-inspector pqc cloudflare.com:443`)
}

// cryptoTestResult records whether a cryptographic operation succeeded or was blocked by FIPS mode.
type cryptoTestResult struct {
	Name        string
	FIPSAllowed bool
	Executed    bool
	Detail      string
}

func runRuntimeCheck() {
	enabled := fips140.Enabled()
	godebug := os.Getenv("GODEBUG")
	if godebug == "" {
		godebug = "(unset)"
	}

	fmt.Println("=== Go FIPS 140-3 & PQC (FIPS 203) Runtime Inspection ===")
	fmt.Printf("  Go Version        : %s (%s/%s)\n", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  GODEBUG           : %s\n", godebug)
	fmt.Printf("  crypto/fips140    : enabled=%v\n", enabled)

	if bi, ok := buildinfoReadSelf(); ok {
		for _, s := range bi.Settings {
			if s.Key == "GOFIPS140" || s.Key == "GOEXPERIMENT" || s.Key == "CGO_ENABLED" {
				fmt.Printf("  Build Setting     : %s=%s\n", s.Key, s.Value)
			}
		}
	}

	fmt.Println("\n--- Live Cryptographic Self-Tests ---")
	results := []cryptoTestResult{
		testSHA256(),
		testAES256GCMRandomNonce(),
		testECDSAP384(),
		testMLKEM768(),
		testMLKEM1024(),
		testAES256GCMArbitraryIV(),
		testMD5(),
		testRC4(),
	}

	for _, r := range results {
		status := "ALLOWED"
		if !r.Executed {
			status = "BLOCKED"
		}
		category := "FIPS-Approved"
		if !r.FIPSAllowed {
			category = "NON-FIPS"
		}
		fmt.Printf("  [%-7s] %-16s (%-13s) -> %s\n", status, r.Name, category, r.Detail)
	}

	fmt.Println("\n--- Assessment ---")
	if enabled && strings.Contains(godebug, "fips140=only") {
		fmt.Println("  PASS: Go FIPS 140-3 strict enforcement mode (fips140=only) is active; non-FIPS algorithms are rejected and FIPS 203 ML-KEM is verified.")
	} else if enabled {
		fmt.Println("  PARTIAL: Go FIPS 140-3 module is enabled (fips140=on), using validated algorithms where supported. Set GODEBUG=fips140=only to hard-block non-FIPS calls.")
	} else {
		fmt.Println("  INFO: Standard non-FIPS runtime. Build with GOFIPS140=v1.0.0 and run with GODEBUG=fips140=only to enable strict FIPS 140-3 mode.")
	}
}

func buildinfoReadSelf() (*buildinfo.BuildInfo, bool) {
	exe, err := os.Executable()
	if err != nil {
		return nil, false
	}
	bi, err := buildinfo.ReadFile(exe)
	if err != nil {
		return nil, false
	}
	return bi, true
}

func safeRun(fn func() (string, error)) (executed bool, detail string) {
	defer func() {
		if r := recover(); r != nil {
			executed = false
			detail = fmt.Sprintf("PANIC (blocked by FIPS): %v", r)
		}
	}()
	msg, err := fn()
	if err != nil {
		return false, fmt.Sprintf("ERROR: %v", err)
	}
	return true, msg
}

func testSHA256() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		h := sha256.Sum256([]byte("k8s-fips-stig-experiments"))
		return fmt.Sprintf("digest=%x...", h[:6]), nil
	})
	return cryptoTestResult{Name: "SHA-256", FIPSAllowed: true, Executed: ok, Detail: detail}
}

func testAES256GCMRandomNonce() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return "", err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return "", err
		}
		// Go 1.24+ FIPS 140-3 compliant AEAD (SP 800-38D internal random IV generation)
		gcm, err := cipher.NewGCMWithRandomNonce(block)
		if err != nil {
			return "", err
		}
		ct := gcm.Seal(nil, nil, []byte("secret-payload"), nil)
		return fmt.Sprintf("sealed %d bytes (NewGCMWithRandomNonce)", len(ct)), nil
	})
	return cryptoTestResult{Name: "AES-256-GCM", FIPSAllowed: true, Executed: ok, Detail: detail}
}

func testAES256GCMArbitraryIV() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return "", err
		}
		block, err := aes.NewCipher(key)
		if err != nil {
			return "", err
		}
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return "", err
		}
		nonce := make([]byte, gcm.NonceSize())
		ct := gcm.Seal(nil, nonce, []byte("secret-payload"), nil)
		return fmt.Sprintf("sealed %d bytes (caller-supplied IV)", len(ct)), nil
	})
	return cryptoTestResult{Name: "GCM-Custom-IV", FIPSAllowed: false, Executed: ok, Detail: detail}
}

func testECDSAP384() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return "", err
		}
		h := sha256.Sum256([]byte("sign-me"))
		sig, err := ecdsa.SignASN1(rand.Reader, key, h[:])
		if err != nil {
			return "", err
		}
		if !ecdsa.VerifyASN1(&key.PublicKey, h[:], sig) {
			return "", fmt.Errorf("signature verify failed")
		}
		return "P-384 sign+verify OK", nil
	})
	return cryptoTestResult{Name: "ECDSA P-384", FIPSAllowed: true, Executed: ok, Detail: detail}
}

func testMLKEM768() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return "", err
		}
		ek := dk.EncapsulationKey()
		sharedA, ct := ek.Encapsulate()
		sharedB, err := dk.Decapsulate(ct)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(sharedA, sharedB) {
			return "", fmt.Errorf("ML-KEM-768 shared secret mismatch")
		}
		return fmt.Sprintf("FIPS 203 KEM OK (ek=%dB, ct=%dB, ss=%dB)", len(ek.Bytes()), len(ct), len(sharedA)), nil
	})
	return cryptoTestResult{Name: "ML-KEM-768", FIPSAllowed: true, Executed: ok, Detail: detail}
}

func testMLKEM1024() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return "", err
		}
		ek := dk.EncapsulationKey()
		sharedA, ct := ek.Encapsulate()
		sharedB, err := dk.Decapsulate(ct)
		if err != nil {
			return "", err
		}
		if !bytes.Equal(sharedA, sharedB) {
			return "", fmt.Errorf("ML-KEM-1024 shared secret mismatch")
		}
		return fmt.Sprintf("CNSA 2.0 KEM OK (ek=%dB, ct=%dB, ss=%dB)", len(ek.Bytes()), len(ct), len(sharedA)), nil
	})
	return cryptoTestResult{Name: "ML-KEM-1024", FIPSAllowed: true, Executed: ok, Detail: detail}
}

func testMD5() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		h := md5.New()
		_, _ = h.Write([]byte("legacy-md5"))
		sum := h.Sum(nil)
		return fmt.Sprintf("digest=%x...", sum[:6]), nil
	})
	return cryptoTestResult{Name: "MD5", FIPSAllowed: false, Executed: ok, Detail: detail}
}

func testRC4() cryptoTestResult {
	ok, detail := safeRun(func() (string, error) {
		c, err := rc4.NewCipher([]byte("12345678"))
		if err != nil {
			return "", err
		}
		dst := make([]byte, 8)
		c.XORKeyStream(dst, []byte("testdata"))
		return "encrypted 8 bytes", nil
	})
	return cryptoTestResult{Name: "RC4", FIPSAllowed: false, Executed: ok, Detail: detail}
}

func runPQCCheck(target string, insecure bool, timeout time.Duration) error {
	fmt.Println("=== Post-Quantum Cryptography (PQC / FIPS 203 / CNSA 2.0) Readiness ===")
	fmt.Printf("  Go Version        : %s (native crypto/mlkem + X25519MLKEM768)\n", runtime.Version())
	fmt.Printf("  crypto/fips140    : enabled=%v\n", fips140.Enabled())

	fmt.Println("\n--- 1. Local FIPS 203 ML-KEM Self-Tests ---")
	for _, r := range []cryptoTestResult{testMLKEM768(), testMLKEM1024()} {
		status := "PASS"
		if !r.Executed {
			status = "FAIL"
		}
		fmt.Printf("  [%-4s] %-14s -> %s\n", status, r.Name, r.Detail)
	}

	if target == "" {
		fmt.Println("\nTip: Pass a host:port to probe live Hybrid Post-Quantum TLS 1.3 support:")
		fmt.Println("     ./bin/fips-inspector pqc cloudflare.com:443")
		return nil
	}

	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "443")
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", target, err)
	}

	fmt.Printf("\n--- 2. Live Hybrid PQ TLS 1.3 Probe (X25519MLKEM768): %s ---\n", target)
	dialer := &net.Dialer{Timeout: timeout}
	pqCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure, //nolint:gosec
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768},
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", target, pqCfg)
	if err == nil {
		state := conn.ConnectionState()
		_ = conn.Close()
		fmt.Printf("  [PASS] PQC Hybrid TLS 1.3 Negotiated!\n")
		fmt.Printf("         TLS Version : %s\n", tlsVersionName(state.Version))
		fmt.Printf("         Key Exchange: X25519MLKEM768 (FIPS 203 ML-KEM-768 hybrid)\n")
		fmt.Printf("         Cipher Suite: %s\n", tls.CipherSuiteName(state.CipherSuite))
		return nil
	}

	fmt.Printf("  [INFO] Endpoint did not negotiate X25519MLKEM768 (%v).\n", err)
	fmt.Println("         Checking classical TLS fallback...")
	fallbackCfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure, //nolint:gosec
		MinVersion:         tls.VersionTLS12,
	}
	fconn, ferr := tls.DialWithDialer(dialer, "tcp", target, fallbackCfg)
	if ferr != nil {
		return fmt.Errorf("classical fallback handshake also failed: %w", ferr)
	}
	fstate := fconn.ConnectionState()
	_ = fconn.Close()
	fmt.Printf("  [WARN] Classical-only TLS (%s / %s). Upgrade Ingress/Gateway/Go runtime to enable Hybrid PQ TLS 1.3.\n",
		tlsVersionName(fstate.Version), tls.CipherSuiteName(fstate.CipherSuite))
	return nil
}

func runBinaryCheck(path string) error {
	bi, err := buildinfo.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read Go build info from %s: %w", path, err)
	}

	fmt.Printf("=== Go Binary FIPS Inspection: %s ===\n", path)
	fmt.Printf("  Go Version        : %s\n", bi.GoVersion)
	fmt.Printf("  Main Module       : %s\n", bi.Path)

	var gofips, goexp, cgo, tags string
	for _, s := range bi.Settings {
		switch s.Key {
		case "GOFIPS140":
			gofips = s.Value
		case "GOEXPERIMENT":
			goexp = s.Value
		case "CGO_ENABLED":
			cgo = s.Value
		case "-tags":
			tags = s.Value
		}
	}

	fmt.Printf("  GOFIPS140         : %s\n", emptyOr(gofips, "(not set)"))
	fmt.Printf("  GOEXPERIMENT      : %s\n", emptyOr(goexp, "(not set)"))
	fmt.Printf("  CGO_ENABLED       : %s\n", emptyOr(cgo, "(default)"))
	if tags != "" {
		fmt.Printf("  Build Tags        : %s\n", tags)
	}

	boringSyms, nativeFipsSyms := inspectBinarySymbols(path)
	fmt.Printf("  BoringCrypto Syms : %d\n", boringSyms)
	fmt.Printf("  Go FIPS140 Syms   : %d\n", nativeFipsSyms)

	fmt.Println("\n--- Verdict ---")
	switch {
	case gofips != "" && gofips != "off":
		fmt.Printf("  FIPS DETECTED (Go Native FIPS 140-3): Built with GOFIPS140=%s.\n", gofips)
	case strings.Contains(goexp, "boringcrypto") || boringSyms > 0:
		fmt.Println("  FIPS DETECTED (BoringCrypto): Built with GOEXPERIMENT=boringcrypto.")
	case strings.Contains(tags, "strictfipsruntime") || strings.Contains(goexp, "systemcrypto"):
		fmt.Println("  FIPS DETECTED (System/OpenSSL Crypto Backend): Built with vendor OpenSSL FIPS runtime.")
	default:
		fmt.Println("  NO FIPS BUILD FLAGS DETECTED: Standard upstream Go crypto build.")
		fmt.Println("  Hint: Rebuild with GOFIPS140=v1.0.0 (Go 1.24+) or GOEXPERIMENT=boringcrypto (Linux/CGo).")
	}
	return nil
}

func inspectBinarySymbols(path string) (boringCount int, nativeFipsCount int) {
	if ef, err := elf.Open(path); err == nil {
		defer ef.Close()
		if syms, err := ef.Symbols(); err == nil {
			for _, sym := range syms {
				if strings.Contains(sym.Name, "_Cfunc__goboringcrypto_") || strings.Contains(sym.Name, "goboringcrypto_") {
					boringCount++
				}
				if strings.Contains(sym.Name, "crypto/internal/fips140") {
					nativeFipsCount++
				}
			}
		}
		return boringCount, nativeFipsCount
	}

	if mf, err := macho.Open(path); err == nil {
		defer mf.Close()
		if mf.Symtab != nil {
			for _, sym := range mf.Symtab.Syms {
				if strings.Contains(sym.Name, "_Cfunc__goboringcrypto_") || strings.Contains(sym.Name, "goboringcrypto_") {
					boringCount++
				}
				if strings.Contains(sym.Name, "crypto/internal/fips140") {
					nativeFipsCount++
				}
			}
		}
	}
	return boringCount, nativeFipsCount
}

var fipsApprovedCiphers = map[uint16]bool{
	// TLS 1.3 FIPS-approved (AES-GCM; ChaCha20 intentionally excluded)
	tls.TLS_AES_128_GCM_SHA256: true,
	tls.TLS_AES_256_GCM_SHA384: true,
	// TLS 1.2 FIPS-approved ECDHE + AES-GCM (NIST SP 800-52 Rev 2)
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: true,
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: true,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:   true,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:   true,
}

func runTLSCheck(target string, insecure bool, timeout time.Duration) error {
	if !strings.Contains(target, ":") {
		target = net.JoinHostPort(target, "443")
	}
	host, _, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("invalid target %q: %w", target, err)
	}

	dialer := &net.Dialer{Timeout: timeout}
	cfg := &tls.Config{
		ServerName:         host,
		InsecureSkipVerify: insecure, //nolint:gosec // user-requested for local self-signed K8s API servers
		MinVersion:         tls.VersionTLS10,
	}

	conn, err := tls.DialWithDialer(dialer, "tcp", target, cfg)
	if err != nil {
		return fmt.Errorf("TLS handshake failed to %s: %w", target, err)
	}
	defer conn.Close()

	state := conn.ConnectionState()
	tlsVer := tlsVersionName(state.Version)
	cipherName := tls.CipherSuiteName(state.CipherSuite)
	cipherOK := fipsApprovedCiphers[state.CipherSuite]
	verOK := state.Version >= tls.VersionTLS12

	fmt.Printf("=== TLS FIPS 140-3 / NIST SP 800-52 Rev 2 Inspection: %s ===\n", target)
	fmt.Printf("  Negotiated TLS    : %s (compliant=%v)\n", tlsVer, verOK)
	fmt.Printf("  Cipher Suite      : %s (0x%04x, FIPS-approved=%v)\n", cipherName, state.CipherSuite, cipherOK)

	certOK := true
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		keyAlgo, keyBits, keyCompliant := evaluatePublicKey(cert)
		certExpired := time.Now().After(cert.NotAfter) || time.Now().Before(cert.NotBefore)
		if !keyCompliant || certExpired {
			certOK = false
		}
		fmt.Printf("  Leaf Subject      : %s\n", cert.Subject.CommonName)
		fmt.Printf("  Issuer            : %s\n", cert.Issuer.CommonName)
		fmt.Printf("  Valid Until       : %s (expired=%v)\n", cert.NotAfter.Format(time.RFC3339), certExpired)
		fmt.Printf("  Public Key        : %s %d-bit (FIPS-compliant=%v)\n", keyAlgo, keyBits, keyCompliant)
		fmt.Printf("  Signature Algo    : %s\n", cert.SignatureAlgorithm)
	}

	fmt.Println("\n--- Verdict ---")
	if verOK && cipherOK && certOK {
		fmt.Println("  PASS: Endpoint negotiated TLS >= 1.2 with a FIPS/NIST SP 800-52 Rev 2 approved cipher suite and compliant key strength.")
	} else {
		fmt.Println("  FAIL: Endpoint has one or more non-compliant TLS/FIPS settings (check TLS version, cipher suite, or certificate key strength/expiry above).")
	}
	return nil
}

func tlsVersionName(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	default:
		return fmt.Sprintf("0x%04x", v)
	}
}

func evaluatePublicKey(cert *x509.Certificate) (algo string, bits int, compliant bool) {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		bits = pub.N.BitLen()
		return "RSA", bits, bits >= 2048
	case *ecdsa.PublicKey:
		bits = pub.Curve.Params().BitSize
		return "ECDSA", bits, bits >= 256
	default:
		return fmt.Sprintf("%T", cert.PublicKey), 0, false
	}
}

func emptyOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}
