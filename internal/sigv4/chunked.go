package sigv4

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bgalush/snowys3/internal/storage"
)

const (
	// MaxChunkHeaderBytes caps a single aws-chunked chunk header line (including CRLF) at 4 KiB.
	MaxChunkHeaderBytes = 4 * 1024
	// MaxChunkSize caps a single aws-chunked chunk payload at 64 MiB.
	MaxChunkSize = 64 * 1024 * 1024
	// MaxTrailerBlockBytes caps the entire aws-chunked trailer block (including final CRLF) at 16 KiB.
	MaxTrailerBlockBytes = 16 * 1024
	// MaxTrailerCount caps the maximum number of trailer header lines at 32.
	MaxTrailerCount = 32
)

// ChunkedConfig configures a streaming aws-chunked ChunkReader.
type ChunkedConfig struct {
	Mode          PayloadMode
	AmzDate       string
	Scope         Scope
	SeedSignature string
	// SigningKey is an optional pre-derived 32-byte SigV4 kSigning key.
	// ChunkReader copies or owns its internal key buffer and zeros it on EOF, error, or Close.
	SigningKey []byte
	// Secret is an optional raw secret_access_key used to derive SigningKey when SigningKey is empty.
	Secret []byte
	// DeclaredTrailers lists the trailer header names declared in x-amz-trailer.
	DeclaredTrailers []string
	// DecodedContentLength enforces the exact decoded byte count when >= 0.
	// Negative values disable upfront decoded length checking.
	DecodedContentLength int64
}

// ChunkReader decodes and cryptographically verifies an AWS S3 aws-chunked stream
// (STREAMING-AWS4-HMAC-SHA256-PAYLOAD, STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER,
// or STREAMING-UNSIGNED-PAYLOAD-TRAILER) while enforcing strict framing DoS caps.
type ChunkReader struct {
	br     *bufio.Reader
	closer io.Closer

	mode                 PayloadMode
	amzDate              string
	scope                Scope
	prevSignature        string
	signingKey           []byte
	decodedContentLength int64

	declaredTrailers []string
	declaredSet      map[string]struct{}
	checksumHeader   string
	checksumAlg      storage.ChecksumAlgorithm

	chunkRemaining   int64
	expectedChunkSig string
	chunkHasher      hash.Hash
	totalDecoded     int64

	receivedTrailers map[string]string
	checksumValue    string
	eof              bool
	err              error
}

// NewChunkReader validates cfg and returns a streaming aws-chunked ChunkReader.
func NewChunkReader(body io.Reader, cfg ChunkedConfig) (*ChunkReader, error) {
	if body == nil {
		body = http.NoBody
	}
	if err := validateChunkedMode(cfg.Mode); err != nil {
		return nil, err
	}

	kSigning, err := initChunkSigningKey(cfg)
	if err != nil {
		return nil, err
	}

	declared, declaredSet, checksumHdr, checksumAlg, err := initDeclaredTrailers(cfg.Mode, cfg.DeclaredTrailers)
	if err != nil {
		clear(kSigning)
		return nil, err
	}

	var closer io.Closer
	if rc, ok := body.(io.Closer); ok {
		closer = rc
	}

	var hasher hash.Hash
	if isSignedChunkMode(cfg.Mode) {
		hasher = sha256.New()
	}

	return &ChunkReader{
		br:                   bufio.NewReaderSize(body, MaxChunkHeaderBytes),
		closer:               closer,
		mode:                 cfg.Mode,
		amzDate:              cfg.AmzDate,
		scope:                cfg.Scope,
		prevSignature:        cfg.SeedSignature,
		signingKey:           kSigning,
		decodedContentLength: cfg.DecodedContentLength,
		declaredTrailers:     declared,
		declaredSet:          declaredSet,
		checksumHeader:       checksumHdr,
		checksumAlg:          checksumAlg,
		chunkHasher:          hasher,
	}, nil
}

func validateChunkedMode(mode PayloadMode) error {
	switch mode {
	case PayloadStreamingSigned, PayloadStreamingSignedTrailer, PayloadStreamingUnsignedTrailer:
		return nil
	case PayloadUnsigned, PayloadHexSHA256:
		return fmt.Errorf("%w: payload mode is not aws-chunked", ErrInvalidArgument)
	default:
		return fmt.Errorf("%w: unsupported aws-chunked payload mode", ErrInvalidArgument)
	}
}

func isSignedChunkMode(mode PayloadMode) bool {
	return mode == PayloadStreamingSigned || mode == PayloadStreamingSignedTrailer
}

func initChunkSigningKey(cfg ChunkedConfig) ([]byte, error) {
	if !isSignedChunkMode(cfg.Mode) {
		return nil, nil
	}
	if _, err := parseStrictAmzDate(cfg.AmzDate); err != nil {
		return nil, err
	}
	if !isLowerHex64(cfg.SeedSignature) {
		return nil, fmt.Errorf("%w: invalid seed signature", ErrAuthorizationHeaderMalformed)
	}
	if len(cfg.SigningKey) > 0 {
		if len(cfg.SigningKey) != sha256.Size {
			return nil, fmt.Errorf("%w: invalid signing key length", ErrInvalidArgument)
		}
		keyCopy := make([]byte, sha256.Size)
		copy(keyCopy, cfg.SigningKey)
		return keyCopy, nil
	}
	if len(cfg.Secret) == 0 {
		return nil, fmt.Errorf("%w: missing signing key or secret for signed aws-chunked stream", ErrInvalidArgument)
	}
	return deriveSigningKey(cfg.Secret, cfg.Scope), nil
}

func initDeclaredTrailers(mode PayloadMode, raw []string) ([]string, map[string]struct{}, string, storage.ChecksumAlgorithm, error) {
	if mode == PayloadStreamingSigned {
		if len(raw) > 0 {
			return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: trailers are not permitted with %s", ErrInvalidArgument, StreamingPayload)
		}
		return nil, nil, "", storage.ChecksumNone, nil
	}

	if len(raw) == 0 {
		return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: trailer streaming mode requires x-amz-trailer", ErrInvalidArgument)
	}
	if len(raw) > MaxTrailerCount {
		return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: declared trailer count exceeds %d", ErrInvalidArgument, MaxTrailerCount)
	}

	declared := make([]string, 0, len(raw))
	declaredSet := make(map[string]struct{}, len(raw))
	var checksumHdr string
	var checksumAlg storage.ChecksumAlgorithm

	for _, item := range raw {
		name := strings.ToLower(strings.TrimSpace(item))
		alg, ok := TrailerNameToAlgorithm(name)
		if !ok {
			return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: unsupported trailer %q", ErrInvalidArgument, item)
		}
		if _, dup := declaredSet[name]; dup {
			return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: duplicate declared trailer %q", ErrInvalidArgument, name)
		}
		if checksumAlg != storage.ChecksumNone {
			return nil, nil, "", storage.ChecksumNone, fmt.Errorf("%w: multiple checksum trailers are not supported", ErrInvalidArgument)
		}
		declaredSet[name] = struct{}{}
		declared = append(declared, name)
		checksumHdr = name
		checksumAlg = alg
	}

	return declared, declaredSet, checksumHdr, checksumAlg, nil
}

// Read decodes and verifies the next decoded payload bytes from the aws-chunked stream.
func (r *ChunkReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.eof {
		return 0, io.EOF
	}
	if len(p) == 0 {
		return 0, nil
	}

	for r.chunkRemaining == 0 {
		done, err := r.readNextChunkHeader()
		if err != nil {
			return 0, r.fail(err)
		}
		if done {
			r.clearKey()
			r.eof = true
			return 0, io.EOF
		}
	}

	buf := p
	if int64(len(buf)) > r.chunkRemaining {
		buf = p[:r.chunkRemaining]
	}

	n, err := r.br.Read(buf)
	if n > 0 {
		if r.chunkHasher != nil {
			_, _ = r.chunkHasher.Write(p[:n])
		}
		r.chunkRemaining -= int64(n)
		r.totalDecoded += int64(n)
	}

	if r.chunkRemaining == 0 {
		if finishErr := r.finishCurrentChunk(); finishErr != nil {
			return 0, r.fail(finishErr)
		}
		return n, nil
	}

	if err != nil {
		if errors.Is(err, io.EOF) {
			return 0, r.fail(r.truncationError())
		}
		return 0, r.fail(err)
	}
	return n, nil
}

// ResolveTrailer returns the verified trailing checksum once the stream reaches EOF.
// Its signature matches storage.ChecksumSpec.ResolveTrailer directly.
func (r *ChunkReader) ResolveTrailer() (storage.ChecksumTrailer, error) {
	if r.err != nil {
		return storage.ChecksumTrailer{}, r.err
	}
	if !r.eof {
		return storage.ChecksumTrailer{}, fmt.Errorf("%w: aws-chunked stream has not completed", ErrIncompleteBody)
	}
	if r.checksumAlg == storage.ChecksumNone {
		return storage.ChecksumTrailer{}, nil
	}
	return storage.ChecksumTrailer{
		Algorithm: r.checksumAlg,
		Expected:  r.checksumValue,
	}, nil
}

// Trailers returns a shallow copy of the verified trailer headers after EOF.
func (r *ChunkReader) Trailers() map[string]string {
	if len(r.receivedTrailers) == 0 {
		return nil
	}
	out := make(map[string]string, len(r.receivedTrailers))
	maps.Copy(out, r.receivedTrailers)
	return out
}

// BytesDecoded returns the number of decoded payload bytes read so far.
func (r *ChunkReader) BytesDecoded() int64 {
	return r.totalDecoded
}

// Close zeros retained signing key material and closes the underlying reader if closable.
func (r *ChunkReader) Close() error {
	r.clearKey()
	if r.closer != nil {
		return r.closer.Close()
	}
	return nil
}

func (r *ChunkReader) fail(err error) error {
	r.err = err
	r.clearKey()
	return err
}

func (r *ChunkReader) clearKey() {
	if len(r.signingKey) > 0 {
		clear(r.signingKey)
		r.signingKey = nil
	}
}

func (r *ChunkReader) truncationError() error {
	if isSignedChunkMode(r.mode) {
		return fmt.Errorf("%w: unexpected EOF in signed aws-chunked stream", ErrSignatureDoesNotMatch)
	}
	return fmt.Errorf("%w: unexpected EOF in aws-chunked stream", ErrIncompleteBody)
}

func (r *ChunkReader) readNextChunkHeader() (bool, error) {
	line, _, err := readLineCRLF(r.br, MaxChunkHeaderBytes)
	if err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return false, r.truncationError()
		}
		return false, err
	}

	size, sig, err := parseChunkHeaderLine(line, isSignedChunkMode(r.mode))
	if err != nil {
		return false, err
	}

	if size == 0 {
		if err := r.finishTerminator(sig); err != nil {
			return false, err
		}
		return true, nil
	}

	if r.decodedContentLength >= 0 && r.totalDecoded+size > r.decodedContentLength {
		return false, fmt.Errorf("%w: decoded chunk bytes exceed x-amz-decoded-content-length", ErrInvalidArgument)
	}

	r.chunkRemaining = size
	r.expectedChunkSig = sig
	if r.chunkHasher != nil {
		r.chunkHasher.Reset()
	}
	return false, nil
}

func (r *ChunkReader) finishCurrentChunk() error {
	if err := expectCRLF(r.br); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return r.truncationError()
		}
		return err
	}
	if !isSignedChunkMode(r.mode) {
		return nil
	}

	chunkHashHex := hex.EncodeToString(r.chunkHasher.Sum(nil))
	expected := computeChunkSignature(r.signingKey, r.amzDate, r.scope, r.prevSignature, chunkHashHex)
	if err := verifySignatureConstantTime(r.expectedChunkSig, expected); err != nil {
		return err
	}
	r.prevSignature = r.expectedChunkSig
	r.expectedChunkSig = ""
	return nil
}

func (r *ChunkReader) finishTerminator(zeroChunkSig string) error {
	if isSignedChunkMode(r.mode) {
		expected := computeChunkSignature(r.signingKey, r.amzDate, r.scope, r.prevSignature, EmptyPayloadSHA256)
		if err := verifySignatureConstantTime(zeroChunkSig, expected); err != nil {
			return err
		}
		r.prevSignature = zeroChunkSig
	}

	if r.mode == PayloadStreamingSigned {
		if err := expectCRLF(r.br); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return r.truncationError()
			}
			return err
		}
		return r.verifyDecodedLength()
	}

	if err := r.readAndVerifyTrailers(); err != nil {
		return err
	}
	return r.verifyDecodedLength()
}

func (r *ChunkReader) verifyDecodedLength() error {
	if r.decodedContentLength >= 0 && r.totalDecoded != r.decodedContentLength {
		return fmt.Errorf("%w: decoded byte count %d does not match x-amz-decoded-content-length %d", ErrIncompleteBody, r.totalDecoded, r.decodedContentLength)
	}
	return nil
}

func (r *ChunkReader) readAndVerifyTrailers() error {
	received, trailerSig, hasTrailerSig, err := r.readTrailerBlock()
	if err != nil {
		return err
	}

	for _, decl := range r.declaredTrailers {
		if _, ok := received[decl]; !ok {
			return fmt.Errorf("%w: missing declared trailer %q", ErrInvalidDigest, decl)
		}
	}

	if r.mode == PayloadStreamingSignedTrailer {
		if !hasTrailerSig {
			return fmt.Errorf("%w: missing x-amz-trailer-signature", ErrSignatureDoesNotMatch)
		}
		canonicalTrailers := formatCanonicalTrailers(received)
		expected := computeTrailerSignature(r.signingKey, r.amzDate, r.scope, r.prevSignature, canonicalTrailers)
		if err := verifySignatureConstantTime(trailerSig, expected); err != nil {
			return err
		}
	}

	r.receivedTrailers = received
	if r.checksumHeader != "" {
		r.checksumValue = received[r.checksumHeader]
	}
	return nil
}

func (r *ChunkReader) readTrailerBlock() (map[string]string, string, bool, error) {
	received := make(map[string]string, len(r.declaredTrailers))
	remBytes := MaxTrailerBlockBytes
	lineCount := 0
	var trailerSig string
	var hasTrailerSig bool

	for {
		line, n, err := readLineCRLF(r.br, remBytes)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, "", false, r.truncationError()
			}
			return nil, "", false, err
		}
		remBytes -= n
		if line == "" {
			return received, trailerSig, hasTrailerSig, nil
		}

		lineCount++
		if lineCount > MaxTrailerCount {
			return nil, "", false, fmt.Errorf("%w: trailer count exceeds %d cap", ErrInvalidArgument, MaxTrailerCount)
		}

		if err := r.applyTrailerLine(line, received, &trailerSig, &hasTrailerSig); err != nil {
			return nil, "", false, err
		}
	}
}

func (r *ChunkReader) applyTrailerLine(line string, received map[string]string, trailerSig *string, hasTrailerSig *bool) error {
	name, val, err := parseTrailerLine(line)
	if err != nil {
		return err
	}
	if name == "x-amz-trailer-signature" {
		if r.mode != PayloadStreamingSignedTrailer {
			return fmt.Errorf("%w: unexpected x-amz-trailer-signature in unsigned stream", ErrInvalidArgument)
		}
		if *hasTrailerSig {
			return fmt.Errorf("%w: duplicate x-amz-trailer-signature", ErrInvalidArgument)
		}
		*hasTrailerSig = true
		*trailerSig = val
		return nil
	}

	if _, declared := r.declaredSet[name]; !declared {
		return fmt.Errorf("%w: undeclared trailer header %q", ErrInvalidArgument, name)
	}
	if _, dup := received[name]; dup {
		return fmt.Errorf("%w: duplicate trailer header %q", ErrInvalidArgument, name)
	}
	received[name] = val
	return nil
}

func parseChunkHeaderLine(line string, signed bool) (int64, string, error) {
	if line == "" {
		return 0, "", fmt.Errorf("%w: empty aws-chunked chunk header", ErrInvalidArgument)
	}

	var sizeHex, sig string
	if signed {
		var ok bool
		sizeHex, sig, ok = strings.Cut(line, ";chunk-signature=")
		if !ok {
			return 0, "", fmt.Errorf("%w: missing chunk-signature in signed aws-chunked header", ErrSignatureDoesNotMatch)
		}
		if !isLowerHex64(sig) {
			return 0, "", fmt.Errorf("%w: invalid chunk-signature format", ErrSignatureDoesNotMatch)
		}
	} else {
		if strings.Contains(line, ";") {
			return 0, "", fmt.Errorf("%w: unexpected chunk extension in unsigned aws-chunked header", ErrInvalidArgument)
		}
		sizeHex = line
	}

	if !isStrictHexDigits(sizeHex) || len(sizeHex) > 15 {
		return 0, "", fmt.Errorf("%w: invalid chunk size %q", ErrInvalidArgument, sizeHex)
	}
	size, err := strconv.ParseInt(sizeHex, 16, 64)
	if err != nil || size < 0 || size > MaxChunkSize {
		return 0, "", fmt.Errorf("%w: chunk size exceeds %d byte cap", ErrInvalidArgument, MaxChunkSize)
	}
	return size, sig, nil
}

func parseTrailerLine(line string) (string, string, error) {
	rawName, rawVal, ok := strings.Cut(line, ":")
	if !ok {
		return "", "", fmt.Errorf("%w: malformed trailer header line", ErrInvalidArgument)
	}
	name := strings.ToLower(strings.TrimSpace(rawName))
	if !isLowerHeaderToken(name) {
		return "", "", fmt.Errorf("%w: invalid trailer header name %q", ErrInvalidArgument, rawName)
	}
	return name, trimAllHeaderValue(rawVal), nil
}

func formatCanonicalTrailers(trailers map[string]string) string {
	names := make([]string, 0, len(trailers))
	for k := range trailers {
		names = append(names, k)
	}
	slices.Sort(names)

	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(trailers[name])
		b.WriteByte('\n')
	}
	return b.String()
}

func computeChunkSignature(kSigning []byte, amzDate string, scope Scope, prevSig, chunkHashHex string) []byte {
	stringToSign := AlgorithmChunkedPayload + "\n" +
		amzDate + "\n" +
		scope.String() + "\n" +
		prevSig + "\n" +
		EmptyPayloadSHA256 + "\n" +
		chunkHashHex
	return hmacSHA256(kSigning, []byte(stringToSign))
}

func computeTrailerSignature(kSigning []byte, amzDate string, scope Scope, prevSig, canonicalTrailers string) []byte {
	stringToSign := AlgorithmChunkedTrailer + "\n" +
		amzDate + "\n" +
		scope.String() + "\n" +
		prevSig + "\n" +
		sha256Hex([]byte(canonicalTrailers))
	return hmacSHA256(kSigning, []byte(stringToSign))
}

func readLineCRLF(br *bufio.Reader, maxBytes int) (string, int, error) {
	if maxBytes < 2 {
		return "", 0, fmt.Errorf("%w: aws-chunked frame exceeds size cap", ErrInvalidArgument)
	}

	var buf []byte
	total := 0
	for {
		frag, err := br.ReadSlice('\n')
		if total+len(frag) > maxBytes {
			return "", total + len(frag), fmt.Errorf("%w: aws-chunked line exceeds %d byte cap", ErrInvalidArgument, maxBytes)
		}
		if len(buf) == 0 && err == nil {
			if len(frag) < 2 || frag[len(frag)-2] != '\r' {
				return "", len(frag), fmt.Errorf("%w: aws-chunked line missing CRLF terminator", ErrInvalidArgument)
			}
			return string(frag[:len(frag)-2]), len(frag), nil
		}
		buf = append(buf, frag...)
		total += len(frag)
		if err == nil {
			if len(buf) < 2 || buf[len(buf)-2] != '\r' {
				return "", total, fmt.Errorf("%w: aws-chunked line missing CRLF terminator", ErrInvalidArgument)
			}
			return string(buf[:len(buf)-2]), total, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			if total >= maxBytes {
				return "", total, fmt.Errorf("%w: aws-chunked line exceeds %d byte cap", ErrInvalidArgument, maxBytes)
			}
			continue
		}
		return "", total, err
	}
}

func expectCRLF(br *bufio.Reader) error {
	var crlf [2]byte
	if _, err := io.ReadFull(br, crlf[:]); err != nil {
		return err
	}
	if crlf[0] != '\r' || crlf[1] != '\n' {
		return fmt.Errorf("%w: expected CRLF after aws-chunked frame", ErrInvalidArgument)
	}
	return nil
}

func isStrictHexDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if _, ok := fromHexChar(s[i]); !ok {
			return false
		}
	}
	return true
}
