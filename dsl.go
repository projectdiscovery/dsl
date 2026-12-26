package dsl

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"net"
	"os"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/projectdiscovery/gcache"
	"github.com/asaskevich/govalidator"
	"github.com/brianvoe/gofakeit/v7"
	"github.com/gosimple/slug"
	"github.com/hashicorp/go-version"
	"github.com/iangcarroll/cookiemonster/pkg/monster"
	"github.com/kataras/jwt"
	"github.com/logrusorgru/aurora"
	"github.com/projectdiscovery/dsl/deserialization"
	"github.com/projectdiscovery/dsl/llm"
	"github.com/projectdiscovery/dsl/randomip"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gostruct"
	"github.com/projectdiscovery/govaluate"
	"github.com/projectdiscovery/mapcidr"
	"github.com/projectdiscovery/utils/conn/connpool"
	jarm "github.com/projectdiscovery/utils/crypto/jarm"
	"github.com/projectdiscovery/utils/errkit"
	hexutil "github.com/projectdiscovery/utils/hex"
	"github.com/projectdiscovery/utils/html"
	maputils "github.com/projectdiscovery/utils/maps"
	randint "github.com/projectdiscovery/utils/rand"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"github.com/spaolacci/murmur3"
	"golang.org/x/text/cases"
	"golang.org/x/text/language"
)

var (
	// FunctionNames is a list of function names for expression evaluation usages
	FunctionNames []string

	// DefaultHelperFunctions is a pre-compiled list of govaluate DSL functions
	DefaultHelperFunctions map[string]govaluate.ExpressionFunction

	funcSignatureRegex = regexp.MustCompile(`(\w+)\s*\((?:([\w\d,\s]+)\s+([.\w\d{}&*]+))?\)([\s.\w\d{}&*]+)?`)

	// unicodeEscapeRegex matches a single escape, trying a UTF-16 surrogate pair
	// first so JSON-style astral runes ("\ud83d\ude80") decode as one rune
	unicodeEscapeRegex = regexp.MustCompile(`\\u[dD][89abAB][0-9a-fA-F]{2}\\u[dD][c-fC-F][0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\U[0-9a-fA-F]{8}`)

	// ErrParsingArg is error when parsing value of argument
	// Use With Caution: Nuclei ignores this error in extractors(ref: https://github.com/projectdiscovery/nuclei/issues/3950)
	ErrParsingArg = errkit.New("error parsing argument value")

	errDuplicateFunc = errors.New("duplicate function")

	DefaultMaxDecompressionSize = int64(10 * 1024 * 1024) // 10MB
	DefaultCacheSize            = 6144
	resultCache                 = gcache.New[uint64, interface{}](DefaultCacheSize).Build()
	// compiledRegexCache reuses compiled patterns across calls; compilation is
	// expensive and *regexp.Regexp is safe for concurrent use. It sits behind an
	// atomic pointer so SetRegexCacheSize can replace it while helpers run; nil
	// disables caching.
	compiledRegexCache atomic.Pointer[gcache.Cache[string, *regexp.Regexp]]

	// Initialize faker functions
	faker = gofakeit.New(0)
)

// firstNonEmptyEnv returns the first non-empty environment variable value
// from the provided list of keys (checked in order).
func firstNonEmptyEnv(keys ...string) string {
	for _, key := range keys {
		if v := os.Getenv(key); v != "" {
			return v
		}
	}
	return ""
}

var PrintDebugCallback func(args ...interface{}) error

var functions []dslFunction
var fakerFunctions []dslFunction

func AddFunction(function dslFunction) error {
	for _, f := range functions {
		if function.Name == f.Name {
			return errkit.Wrapf(errDuplicateFunc, "duplicate helper function key: %q", f.Name)
		}
	}
	functions = append(functions, function)
	return nil
}

func addFakerFunction(function dslFunction) error {
	for _, f := range functions {
		if function.Name == f.Name {
			return fmt.Errorf("%w: %q", errDuplicateFunc, f.Name)
		}
	}
	fakerFunctions = append(fakerFunctions, function)
	return nil
}

func MustAddFunction(function dslFunction) {
	if err := AddFunction(function); err != nil {
		panic(err)
	}
}

// compileRegex returns the compiled form of pattern, reusing an earlier
// compilation where there is one.
//
// The DSL regex helpers are commonly called many times with the same pattern
// but different subjects, so patterns repeat while subjects do not. Compiling
// on every call is costly; *regexp.Regexp is safe for concurrent use, so one
// compilation can be shared by every caller.
func compileRegex(pattern string) (*regexp.Regexp, error) {
	cache := compiledRegexCache.Load()
	if cache == nil || len(pattern) > maxCachedRegexLen {
		return regexp.Compile(pattern)
	}

	if compiled, err := (*cache).GetIFPresent(pattern); err == nil {
		return compiled, nil
	}

	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	_ = (*cache).Set(pattern, compiled)

	return compiled, nil
}

// maxCachedRegexLen bounds cache memory, since a compiled program grows with its
// pattern: ~3.5 KB at 40 bytes, ~14 KB at 256, ~70 KB at 1 KB. Longer patterns
// are compiled per call.
const maxCachedRegexLen = 256

// SetRegexCacheSize replaces the compiled-regex cache with an empty one holding
// up to size patterns, evicting least recently used first. A size of zero or
// less disables caching.
//
// The default of DefaultCacheSize suits callers with a modest set of patterns.
// A caller that evaluates more distinct patterns per pass than the cache holds
// gets no hits at all, since each pattern is evicted before it comes round
// again; such a caller should size the cache to its pattern set. Memory is
// roughly 2.5–14 KB per cached pattern, depending on its length.
func SetRegexCacheSize(size int) {
	if size <= 0 {
		compiledRegexCache.Store(nil)
		return
	}

	cache := gcache.New[string, *regexp.Regexp](size).LRU().Build()
	compiledRegexCache.Store(&cache)
}

func init() {
	SetRegexCacheSize(DefaultCacheSize)
}

// maxRepeatLength is the longest string repeat will build.
const maxRepeatLength = 1 << 26

// maxGeneratedLength is the longest string padding and the rand_* helpers will build.
const maxGeneratedLength = 1 << 26

func init() {
	// note: index helper is zero based
	MustAddFunction(NewWithPositionalArgs("index", 2, true, func(args ...interface{}) (interface{}, error) {
		index, err := strconv.ParseInt(toString(args[1]), 10, 64)
		if err != nil {
			return nil, err
		}
		// If the first argument is a slice, we index into it
		switch v := args[0].(type) {
		case []string:
			l := int64(len(v))
			if index < 0 || index >= l {
				return nil, fmt.Errorf("index out of range for %v: %d", v, index)
			}
			return v[index], nil
		default:
			// Otherwise, we index into the string
			str := toString(v)
			l := int64(len(str))
			if index < 0 || index >= l {
				return nil, fmt.Errorf("index out of range for %v: %d", v, index)
			}
			return str[index : index+1], nil
		}
	}))

	MustAddFunction(NewWithPositionalArgs("len", 1, true, func(args ...interface{}) (interface{}, error) {
		var length int
		value := reflect.ValueOf(args[0])
		switch value.Kind() {
		case reflect.Slice:
			length = value.Len()
		case reflect.Map:
			length = value.Len()
		default:
			length = len(toString(args[0]))
		}
		return float64(length), nil
	}))

	MustAddFunction(NewWithPositionalArgs("to_upper", 1, true, func(args ...interface{}) (interface{}, error) {
		return strings.ToUpper(toString(args[0])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("to_lower", 1, true, func(args ...interface{}) (interface{}, error) {
		return strings.ToLower(toString(args[0])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("to_slug", 1, true, func(args ...interface{}) (interface{}, error) {
		words := strings.FieldsFunc(toString(args[0]), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
		return strings.Join(words, "-"), nil
	}))
	MustAddFunction(NewWithMultipleSignatures("sort", []string{
		"(input string) string",
		"(input number) string",
		"(elements ...interface{}) []interface{}"},
		true,
		func(args ...interface{}) (interface{}, error) {
			argCount := len(args)
			switch argCount {
			case 0:
				return nil, ErrInvalidDslFunction
			case 1:
				runes := []rune(toString(args[0]))
				sort.Slice(runes, func(i int, j int) bool {
					return runes[i] < runes[j]
				})
				return string(runes), nil
			default:
				tokens := make([]string, 0, argCount)
				for _, arg := range args {
					tokens = append(tokens, toString(arg))
				}
				sort.Strings(tokens)
				return tokens, nil
			}
		},
	))

	MustAddFunction(NewWithMultipleSignatures("zip", []string{"(file_entry string, content string, ... ) []byte"}, true, func(args ...interface{}) (interface{}, error) {
		if len(args) == 0 || len(args)%2 != 0 {
			return nil, fmt.Errorf("zip function requires pairs of file entry and content")
		}

		buf := new(bytes.Buffer)
		zipWriter := zip.NewWriter(buf)

		for i := 0; i < len(args); i += 2 {
			fileEntry, ok := args[i].(string)
			if !ok {
				return nil, fmt.Errorf("file entry must be a string")
			}
			content, ok := args[i+1].(string)
			if !ok {
				return nil, fmt.Errorf("content must be a string")
			}

			f, err := zipWriter.Create(fileEntry)
			if err != nil {
				return nil, err
			}
			_, err = f.Write([]byte(content))
			if err != nil {
				return nil, err
			}
		}

		err := zipWriter.Close()
		if err != nil {
			return nil, err
		}

		return buf.Bytes(), nil
	}))
	MustAddFunction(NewWithMultipleSignatures("uniq", []string{
		"(input string) string",
		"(input number) string",
		"(elements ...interface{}) []interface{}"},
		true,
		func(args ...interface{}) (interface{}, error) {
			argCount := len(args)
			switch argCount {
			case 0:
				return nil, ErrInvalidDslFunction
			case 1:
				builder := &strings.Builder{}
				visited := make(map[rune]struct{})
				for _, i := range toString(args[0]) {
					if _, isRuneSeen := visited[i]; !isRuneSeen {
						builder.WriteRune(i)
						visited[i] = struct{}{}
					}
				}
				return builder.String(), nil
			default:
				result := make([]string, 0, argCount)
				visited := make(map[string]struct{})
				for _, i := range args[0:] {
					if _, isStringSeen := visited[toString(i)]; !isStringSeen {
						result = append(result, toString(i))
						visited[toString(i)] = struct{}{}
					}
				}
				return result, nil
			}
		},
	))
	MustAddFunction(NewWithPositionalArgs("repeat", 2, true, func(args ...interface{}) (interface{}, error) {
		count, err := strconv.Atoi(toString(args[1]))
		if err != nil {
			return nil, ErrInvalidDslFunction
		}
		if count < 0 {
			return nil, errkit.New("negative count")
		}
		str := toString(args[0])
		if len(str) > 0 && count > maxRepeatLength/len(str) {
			return nil, errkit.New("repeat result too large")
		}
		return strings.Repeat(str, count), nil
	}))
	MustAddFunction(NewWithPositionalArgs("replace", 3, true, func(args ...interface{}) (interface{}, error) {
		return strings.ReplaceAll(toString(args[0]), toString(args[1]), toString(args[2])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("replace_regex", 3, true, func(args ...interface{}) (interface{}, error) {
		compiled, err := compileRegex(toString(args[1]))
		if err != nil {
			return nil, err
		}
		return compiled.ReplaceAllString(toString(args[0]), toString(args[2])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.Trim(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim_left", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.TrimLeft(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim_right", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.TrimRight(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim_space", 1, true, func(args ...interface{}) (interface{}, error) {
		return strings.TrimSpace(toString(args[0])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim_prefix", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.TrimPrefix(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("trim_suffix", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.TrimSuffix(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("reverse", 1, true, func(args ...interface{}) (interface{}, error) {
		return stringsutil.Reverse(toString(args[0])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("base64", 1, true, func(args ...interface{}) (interface{}, error) {
		return base64.StdEncoding.EncodeToString([]byte(toString(args[0]))), nil
	}))
	MustAddFunction(NewWithPositionalArgs("gzip", 1, true, func(args ...interface{}) (interface{}, error) {
		buffer := &bytes.Buffer{}
		writer := gzip.NewWriter(buffer)
		if _, err := writer.Write([]byte(toString(args[0]))); err != nil {
			_ = writer.Close()
			return "", err
		}
		_ = writer.Close()

		return buffer.String(), nil
	}))
	MustAddFunction(NewWithSingleSignature("gzip_decode",
		"(data string, optionalReadLimit int) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}

			argData := toString(args[0])
			readLimit := DefaultMaxDecompressionSize

			if len(args) > 1 {
				limit, err := toInt64(args[1])
				if err == nil {
					readLimit = limit
				}
			}

			reader, err := gzip.NewReader(strings.NewReader(argData))
			if err != nil {
				return "", err
			}
			limitReader := io.LimitReader(reader, readLimit)

			data, err := io.ReadAll(limitReader)
			if err != nil && err != io.EOF {
				_ = reader.Close()

				return "", err
			}
			_ = reader.Close()

			return string(data), nil
		}))
	MustAddFunction(NewWithPositionalArgs("zlib", 1, true, func(args ...interface{}) (interface{}, error) {
		buffer := &bytes.Buffer{}
		writer := zlib.NewWriter(buffer)
		if _, err := writer.Write([]byte(toString(args[0]))); err != nil {
			_ = writer.Close()
			return "", err
		}
		_ = writer.Close()

		return buffer.String(), nil
	}))
	MustAddFunction(NewWithSingleSignature("zlib_decode",
		"(data string, optionalReadLimit int) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}

			argData := toString(args[0])
			readLimit := DefaultMaxDecompressionSize

			if len(args) > 1 {
				limit, err := toInt64(args[1])
				if err == nil {
					readLimit = limit
				}
			}

			reader, err := zlib.NewReader(strings.NewReader(argData))
			if err != nil {
				return "", err
			}
			limitReader := io.LimitReader(reader, readLimit)

			data, err := io.ReadAll(limitReader)
			if err != nil && err != io.EOF {
				_ = reader.Close()

				return "", err
			}
			_ = reader.Close()

			return string(data), nil
		}))

	MustAddFunction(NewWithPositionalArgs("deflate", 1, true, func(args ...interface{}) (interface{}, error) {
		buffer := &bytes.Buffer{}
		writer, err := flate.NewWriter(buffer, -1)
		if err != nil {
			return "", err
		}
		if _, err := writer.Write([]byte(toString(args[0]))); err != nil {
			_ = writer.Close()
			return "", err
		}
		_ = writer.Close()

		return buffer.String(), nil
	}))
	MustAddFunction(NewWithSingleSignature("inflate",
		"(data string, optionalReadLimit int) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}

			argData := toString(args[0])
			readLimit := DefaultMaxDecompressionSize

			if len(args) > 1 {
				limit, err := toInt64(args[1])
				if err == nil {
					readLimit = limit
				}
			}

			reader := flate.NewReader(strings.NewReader(argData))
			limitReader := io.LimitReader(reader, readLimit)

			data, err := io.ReadAll(limitReader)
			if err != nil && err != io.EOF {
				_ = reader.Close()

				return "", err
			}
			_ = reader.Close()

			return string(data), nil
		}))

	MustAddFunction(NewWithSingleSignature("date_time",
		"(dateTimeFormat string, optionalUnixTime interface{}) string",
		false,
		func(arguments ...interface{}) (interface{}, error) {
			argumentsSize := len(arguments)
			if argumentsSize < 1 || argumentsSize > 2 {
				return nil, ErrInvalidDslFunction
			}

			dateTimeFormat := toString(arguments[0])
			dateTimeFormatFragment := dateFormatRegex.FindAllStringSubmatch(dateTimeFormat, -1)

			currentTime, err := parseTimeOrNow(arguments)
			if err != nil {
				return nil, err
			}

			if len(dateTimeFormatFragment) > 0 {
				return doSimpleTimeFormat(dateTimeFormatFragment, currentTime, dateTimeFormat)
			} else {
				return currentTime.Format(dateTimeFormat), nil
			}
		}))
	MustAddFunction(NewWithPositionalArgs("base64_py", 1, true, func(args ...interface{}) (interface{}, error) {
		// python encodes to base64 with lines of 76 bytes terminated by new line "\n"
		stdBase64 := base64.StdEncoding.EncodeToString([]byte(toString(args[0])))
		return insertInto(stdBase64, 76, '\n'), nil
	}))
	// JWTs and PKCE challenges use this unpadded URL-safe form (RFC 4648 section 5).
	MustAddFunction(NewWithPositionalArgs("base64_url", 1, true, func(args ...interface{}) (interface{}, error) {
		return base64.RawURLEncoding.EncodeToString([]byte(toString(args[0]))), nil
	}))
	MustAddFunction(NewWithPositionalArgs("base64_decode", 1, true, func(args ...interface{}) (interface{}, error) {
		data, err := base64.StdEncoding.DecodeString(toString(args[0]))
		return string(data), err
	}))
	MustAddFunction(NewWithSingleSignature("url_encode",
		"(s string, optionalEncodeAllSpecialChars bool) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}
			var encodeAllChars bool
			s := toString(args[0])

			if len(args) > 1 {
				// govaluate hands a numeric literal over as float64, which the
				// type switch that used to live here did not cover, so
				// url_encode(s, 1) inside a template quietly kept the default
				// behaviour. toBool is what the other helpers take flags with.
				encodeAllChars = toBool(args[1])
			}

			shouldEscape := func(c rune, encodeAllChars bool) bool {
				isAlphanums := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
				if encodeAllChars {
					return isAlphanums
				}

				return isAlphanums || (c == '-' || c == '_' || c == '.' || c == '!' || c == '~' || c == '*' || c == '\'' || c == '(' || c == ')')
			}

			var result strings.Builder
			// Percent-encoding is defined over bytes, so walk the string a byte
			// at a time. Ranging over runes turned every byte that is not valid
			// UTF-8 into U+FFFD, so binary input came back out as %EF%BF%BD and
			// the original bytes were gone. Every character kept literally is
			// ASCII, so the byte and the rune agree on that side.
			for i := 0; i < len(s); i++ {
				if c := s[i]; shouldEscape(rune(c), encodeAllChars) {
					result.WriteByte(c)
				} else {
					fmt.Fprintf(&result, "%%%02X", c)
				}
			}
			return result.String(), nil
		},
	))
	MustAddFunction(NewWithPositionalArgs("url_decode", 1, true, func(args ...interface{}) (interface{}, error) {
		s := toString(args[0])
		var result strings.Builder
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) {
				if hex, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
					result.WriteByte(byte(hex))
					i += 2
				} else {
					result.WriteByte(s[i])
				}
			} else {
				result.WriteByte(s[i])
			}
		}
		return result.String(), nil
	}))
	MustAddFunction(NewWithMultipleSignatures("hex_encode", []string{
		"(data interface{}) interface{}",
		"(data interface{}, optionalFormat string) interface{}"},
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 1 || len(args) > 2 {
				return nil, ErrInvalidDslFunction
			}

			// hexutil.Encode takes any but only reads a string or a []byte,
			// and returns "" for anything else. govaluate hands a numeric
			// literal over as a float64, so hex_encode(1234) used to come back
			// empty, while base64 and md5 encode the digits like every other
			// helper here does.
			data := toString(args[0])
			if len(args) == 1 {
				// Default behavior: standard hex format
				return hexutil.Encode(data), nil
			}

			// Optional format parameter
			format := toString(args[1])
			return hexutil.Encode(data, format), nil
		}))
	MustAddFunction(NewWithPositionalArgs("hex_decode", 1, true, func(args ...interface{}) (interface{}, error) {
		decodeString, err := hex.DecodeString(toString(args[0]))
		return string(decodeString), err
	}))
	MustAddFunction(NewWithPositionalArgs("unicode_encode", 1, true, func(args ...interface{}) (interface{}, error) {
		// UTF-16 code units, as JSON and JavaScript escape runes outside the BMP
		var result strings.Builder
		for _, u := range utf16.Encode([]rune(toString(args[0]))) {
			fmt.Fprintf(&result, `\u%04x`, u)
		}
		return result.String(), nil
	}))
	MustAddFunction(NewWithPositionalArgs("unicode_decode", 1, true, func(args ...interface{}) (interface{}, error) {
		// lone surrogates and out-of-range code points are left as written
		result := unicodeEscapeRegex.ReplaceAllStringFunc(toString(args[0]), func(match string) string {
			r := hexRune(match[2:6])
			if len(match) == 12 {
				r = utf16.DecodeRune(r, hexRune(match[8:]))
			} else if match[1] == 'U' {
				r = hexRune(match[2:])
			}
			if !utf8.ValidRune(r) {
				return match
			}
			return string(r)
		})
		return result, nil
	}))
	MustAddFunction(NewWithPositionalArgs("hmac", 3, true, func(args ...interface{}) (interface{}, error) {
		hashAlgorithm := args[0]
		data := toString(args[1])
		secretKey := toString(args[2])

		var hashFunction func() hash.Hash
		switch hashAlgorithm {
		case "sha1", "sha-1":
			hashFunction = sha1.New
		case "sha256", "sha-256":
			hashFunction = sha256.New
		case "sha512", "sha-512":
			hashFunction = sha512.New
		default:
			return nil, fmt.Errorf("unsupported hash algorithm: '%s'", hashAlgorithm)
		}

		h := hmac.New(hashFunction, []byte(secretKey))
		h.Write([]byte(data))
		return hex.EncodeToString(h.Sum(nil)), nil
	}))
	MustAddFunction(NewWithSingleSignature("html_escape",
		"(s string, optionalConvertAllChars bool) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}
			s := toString(args[0])
			if len(args) > 1 {
				convertAllChars := toBool(args[1])
				if convertAllChars {
					return strToNumEntities(s), nil
				}
			}

			return html.EscapeString(s), nil
		}))
	MustAddFunction(NewWithPositionalArgs("html_unescape", 1, true, func(args ...interface{}) (interface{}, error) {
		return html.UnescapeString(toString(args[0])), nil
	}))
	MustAddFunction(NewWithPositionalArgs("md5", 1, true, func(args ...interface{}) (interface{}, error) {
		return toHexEncodedHash(md5.New(), toString(args[0]))
	}))
	MustAddFunction(NewWithPositionalArgs("sha512", 1, true, func(args ...interface{}) (interface{}, error) {
		return toHexEncodedHash(sha512.New(), toString(args[0]))
	}))
	MustAddFunction(NewWithPositionalArgs("sha256", 1, true, func(args ...interface{}) (interface{}, error) {
		return toHexEncodedHash(sha256.New(), toString(args[0]))
	}))
	MustAddFunction(NewWithPositionalArgs("sha1", 1, true, func(args ...interface{}) (interface{}, error) {
		return toHexEncodedHash(sha1.New(), toString(args[0]))
	}))
	MustAddFunction(NewWithPositionalArgs("mmh3", 1, true, func(args ...interface{}) (interface{}, error) {
		hasher := murmur3.New32WithSeed(0)
		hasher.Write([]byte(fmt.Sprint(args[0]))) //nolint
		return fmt.Sprintf("%d", int32(hasher.Sum32())), nil
	}))
	MustAddFunction(NewWithPositionalArgs("contains", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.Contains(toString(args[0]), toString(args[1])), nil
	}))
	MustAddFunction(NewWithSingleSignature("contains_all",
		"(body interface{}, substrs ...string) bool",
		true,
		containsAll))
	MustAddFunction(NewWithSingleSignature("contains_any",
		"(body interface{}, substrs ...string) bool",
		true,
		containsAny))
	MustAddFunction(NewWithPositionalArgs("icontains", 2, true, func(args ...interface{}) (interface{}, error) {
		return strings.Contains(strings.ToLower(toString(args[0])), strings.ToLower(toString(args[1]))), nil
	}))
	MustAddFunction(NewWithSingleSignature("icontains_all",
		"(body interface{}, substrs ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			return containsAll(toLowerArgs(args)...)
		}))
	MustAddFunction(NewWithSingleSignature("icontains_any",
		"(body interface{}, substrs ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			return containsAny(toLowerArgs(args)...)
		}))
	MustAddFunction(NewWithSingleSignature("starts_with",
		"(str string, prefix ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}
			for _, prefix := range args[1:] {
				if strings.HasPrefix(toString(args[0]), toString(prefix)) {
					return true, nil
				}
			}
			return false, nil
		}))
	MustAddFunction(NewWithSingleSignature("line_starts_with",
		"(str string, prefix ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}
			for _, line := range strings.Split(toString(args[0]), "\n") {
				for _, prefix := range args[1:] {
					if strings.HasPrefix(line, toString(prefix)) {
						return true, nil
					}
				}
			}
			return false, nil
		}))
	MustAddFunction(NewWithSingleSignature("ends_with",
		"(str string, suffix ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}
			for _, suffix := range args[1:] {
				if strings.HasSuffix(toString(args[0]), toString(suffix)) {
					return true, nil
				}
			}
			return false, nil
		}))
	MustAddFunction(NewWithSingleSignature("line_ends_with",
		"(str string, suffix ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}
			for _, line := range strings.Split(toString(args[0]), "\n") {
				// lines in HTTP responses are usually terminated by \r\n
				line = strings.TrimSuffix(line, "\r")
				for _, suffix := range args[1:] {
					if strings.HasSuffix(line, toString(suffix)) {
						return true, nil
					}
				}
			}
			return false, nil
		}))
	MustAddFunction(NewWithSingleSignature("concat",
		"(args ...interface{}) string",
		true,
		func(arguments ...interface{}) (interface{}, error) {
			builder := &strings.Builder{}
			for _, argument := range arguments {
				builder.WriteString(toString(argument))
			}
			return builder.String(), nil
		}))
	MustAddFunction(NewWithMultipleSignatures("split", []string{
		"(input string, n int) []string",
		"(input string, separator string, optionalChunkSize) []string"},
		true,
		func(arguments ...interface{}) (interface{}, error) {
			argumentsSize := len(arguments)
			switch argumentsSize {
			case 2:
				input := toString(arguments[0])
				separatorOrCount := toString(arguments[1])

				count, err := strconv.Atoi(separatorOrCount)
				if err != nil {
					return strings.Split(input, separatorOrCount), nil
				}
				return toChunks(input, count), nil
			case 3:
				input := toString(arguments[0])
				separator := toString(arguments[1])
				count, err := strconv.Atoi(toString(arguments[2]))
				if err != nil {
					return nil, ErrInvalidDslFunction
				}
				return strings.SplitN(input, separator, count), nil
			default:
				return nil, ErrInvalidDslFunction
			}
		}))
	MustAddFunction(NewWithMultipleSignatures("join", []string{
		"(separator string, elements ...interface{}) string",
		"(separator string, elements []interface{}) string"},
		true,
		func(arguments ...interface{}) (interface{}, error) {
			argumentsSize := len(arguments)
			switch {
			case argumentsSize < 2:
				return nil, ErrInvalidDslFunction
			case argumentsSize == 2:
				separator := toString(arguments[0])
				elements, ok := arguments[1].([]string)

				if !ok {
					return nil, errkit.New("cannot cast elements into string")
				}

				return strings.Join(elements, separator), nil
			default:
				separator := toString(arguments[0])
				elements := arguments[1:argumentsSize]

				stringElements := make([]string, 0, argumentsSize)
				for _, element := range elements {
					if _, ok := element.([]string); ok {
						return nil, errkit.New("cannot use join on more than one slice element")
					}

					stringElements = append(stringElements, toString(element))
				}
				return strings.Join(stringElements, separator), nil
			}
		}))
	MustAddFunction(NewWithPositionalArgs("regex", 2, true, func(args ...interface{}) (interface{}, error) {
		compiled, err := compileRegex(toString(args[0]))
		if err != nil {
			return nil, err
		}
		return compiled.MatchString(toString(args[1])), nil
	}))
	MustAddFunction(NewWithSingleSignature("regex_all",
		"(pattern string, inputs ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}

			compiled, err := compileRegex(toString(args[0]))
			if err != nil {
				return nil, err
			}

			for _, arg := range args[1:] {
				if !compiled.MatchString(toString(arg)) {
					return false, nil
				}
			}

			return true, nil
		}))
	MustAddFunction(NewWithSingleSignature("regex_any",
		"(pattern string, inputs ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}

			pattern := toString(args[0])
			compiled, err := compileRegex(pattern)
			if err != nil {
				return nil, err
			}

			for _, arg := range args[1:] {
				if compiled.MatchString(toString(arg)) {
					return true, nil
				}
			}

			return false, nil
		}))
	MustAddFunction(NewWithSingleSignature("regex_extract",
		"(pattern, input string, optionalGroup int) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 || len(args) > 3 {
				return nil, ErrInvalidDslFunction
			}

			compiled, err := compileRegex(toString(args[0]))
			if err != nil {
				return nil, err
			}

			group := 0
			if len(args) == 3 {
				if group, err = toInt(args[2]); err != nil {
					return nil, err
				}
			}
			if group < 0 || group > compiled.NumSubexp() {
				return nil, fmt.Errorf("regex_extract: group %d out of range, pattern has %d", group, compiled.NumSubexp())
			}

			match := compiled.FindStringSubmatch(toString(args[1]))
			if match == nil {
				return "", nil
			}
			return match[group], nil
		}))
	MustAddFunction(NewWithSingleSignature("equals_any",
		"(s interface{}, subs ...interface{}) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}

			s := toString(args[0])

			for _, arg := range args[1:] {
				if toString(arg) == s {
					return true, nil
				}
			}

			return false, nil
		}))
	MustAddFunction(NewWithPositionalArgs("remove_bad_chars", 2, true, func(args ...interface{}) (interface{}, error) {
		input := toString(args[0])
		badChars := toString(args[1])
		return TrimAll(input, badChars), nil
	}))
	MustAddFunction(NewWithSingleSignature("rand_char",
		"(optionalCharSet string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			charSet := letters + numbers

			argSize := len(args)
			if argSize != 0 && argSize != 1 {
				return nil, ErrInvalidDslFunction
			}

			if argSize >= 1 {
				inputCharSet := toString(args[0])
				if strings.TrimSpace(inputCharSet) != "" {
					charSet = inputCharSet
				}
			}
			return RandSeq(charSet, 1), nil
		}))
	MustAddFunction(NewWithSingleSignature("rand_base",
		"(length uint, optionalCharSet string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			charSet := letters + numbers

			argSize := len(args)
			if argSize < 1 || argSize > 3 {
				return nil, ErrInvalidDslFunction
			}

			length, err := toInt(args[0])
			if err != nil {
				return nil, err
			}
			if length > maxGeneratedLength {
				return nil, errkit.New("length too large")
			}

			if argSize == 2 {
				inputCharSet := toString(args[1])
				if strings.TrimSpace(inputCharSet) != "" {
					charSet = inputCharSet
				}
			}
			return RandSeq(charSet, length), nil
		}))
	MustAddFunction(NewWithSingleSignature("rand_text_alphanumeric",
		"(length uint, optionalBadChars string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			badChars := ""

			argSize := len(args)
			if argSize != 1 && argSize != 2 {
				return nil, ErrInvalidDslFunction
			}

			length, err := toInt(args[0])
			if err != nil {
				return nil, err
			}
			if length > maxGeneratedLength {
				return nil, errkit.New("length too large")
			}

			if argSize == 2 {
				badChars = toString(args[1])
			}
			chars := TrimAll(letters+numbers, badChars)
			return RandSeq(chars, length), nil
		}))
	MustAddFunction(NewWithSingleSignature("rand_text_alpha",
		"(length uint, optionalBadChars string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			badChars := ""

			argSize := len(args)
			if argSize != 1 && argSize != 2 {
				return nil, ErrInvalidDslFunction
			}

			length, err := toInt(args[0])
			if err != nil {
				return nil, err
			}
			if length > maxGeneratedLength {
				return nil, errkit.New("length too large")
			}

			if argSize == 2 {
				badChars = toString(args[1])
			}
			chars := TrimAll(letters, badChars)
			return RandSeq(chars, length), nil
		}))
	MustAddFunction(NewWithSingleSignature("rand_text_numeric",
		"(length uint, optionalBadNumbers string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			argSize := len(args)
			if argSize != 1 && argSize != 2 {
				return nil, ErrInvalidDslFunction
			}

			length, err := toInt(args[0])
			if err != nil {
				return nil, err
			}
			if length > maxGeneratedLength {
				return nil, errkit.New("length too large")
			}
			badNumbers := ""

			if argSize == 2 {
				badNumbers = toString(args[1])
			}

			chars := TrimAll(numbers, badNumbers)
			return RandSeq(chars, length), nil
		}))
	MustAddFunction(NewWithSingleSignature("rand_int",
		"(optionalMin, optionalMax uint) int",
		false,
		func(args ...interface{}) (interface{}, error) {
			argSize := len(args)
			if argSize > 2 {
				return nil, ErrInvalidDslFunction
			}

			min := 0
			max := math.MaxInt32

			if argSize >= 1 {
				convertedMin, err := toInt(args[0])
				if err != nil {
					return nil, err
				}
				min = convertedMin
			}
			if argSize == 2 {
				convertedMax, err := toInt(args[1])
				if err != nil {
					return nil, err
				}
				max = convertedMax
			}

			rint, err := randint.IntN(max - min)
			return rint + min, err
		}))
	MustAddFunction(NewWithSingleSignature("rand_ip",
		"(cidr ...string) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}
			var cidrs []string
			for _, arg := range args {
				cidrs = append(cidrs, toString(arg))
			}
			return randomip.GetRandomIPWithCidr(cidrs...)
		}))
	MustAddFunction(NewWithPositionalArgs("generate_java_gadget", 3, true, func(args ...interface{}) (interface{}, error) {
		gadget := toString(args[0])
		cmd := toString(args[1])
		encoding := toString(args[2])
		data := deserialization.GenerateJavaGadget(gadget, cmd, encoding)
		return data, nil
	}))
	MustAddFunction(NewWithPositionalArgs("generate_dotnet_gadget", 4, true, func(args ...interface{}) (interface{}, error) {
		gadget := toString(args[0])
		cmd := toString(args[1])
		formatter := toString(args[2])
		encoding := toString(args[3])
		data := deserialization.GenerateDotNetGadget(gadget, cmd, formatter, encoding)
		return data, nil
	}))
	MustAddFunction(NewWithSingleSignature("unix_time",
		"(optionalSeconds uint) float64",
		false,
		func(args ...interface{}) (interface{}, error) {
			seconds := 0

			argSize := len(args)
			if argSize != 0 && argSize != 1 {
				return nil, ErrInvalidDslFunction
			} else if argSize == 1 {
				convertedSeconds, err := toInt(args[0])
				if err != nil {
					return nil, err
				}
				seconds = convertedSeconds
			}

			offset := time.Now().Add(time.Duration(seconds) * time.Second)
			return float64(offset.Unix()), nil
		}))
	MustAddFunction(NewWithSingleSignature("to_unix_time",
		"(input string, optionalLayout string) int64",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) == 0 {
				return nil, ErrInvalidDslFunction
			}
			input := toString(args[0])

			nr, err := strconv.ParseFloat(input, 64)
			if err == nil {
				return int64(nr), nil
			}

			if len(args) == 1 {
				for _, layout := range defaultDateTimeLayouts {
					parsedTime, err := time.Parse(layout, input)
					if err == nil {
						return parsedTime.Unix(), nil
					}
				}
				return nil, fmt.Errorf("could not parse the current input with the default layouts")
			} else if len(args) == 2 {
				layout := toString(args[1])
				parsedTime, err := time.Parse(layout, input)
				if err != nil {
					return nil, fmt.Errorf("could not parse the current input with the '%s' layout", layout)
				}
				return parsedTime.Unix(), err
			} else {
				return nil, ErrInvalidDslFunction
			}
		}))
	MustAddFunction(NewWithSingleSignature("wait_for",
		"(seconds uint)",
		false,
		func(args ...interface{}) (interface{}, error) {
			if len(args) != 1 {
				return nil, ErrInvalidDslFunction
			}
			seconds, err := toInt(args[0])
			if err != nil {
				return nil, err
			}
			time.Sleep(time.Duration(seconds) * time.Second)
			return true, nil
		}))
	MustAddFunction(NewWithSingleSignature("compare_versions",
		"(firstVersion, constraints ...string) bool",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}

			firstParsed, parseErr := version.NewVersion(toString(args[0]))
			if parseErr != nil {
				return nil, errkit.Combine(ErrParsingArg, parseErr)
			}

			var versionConstraints []string
			for _, constraint := range args[1:] {
				versionConstraints = append(versionConstraints, toString(constraint))
			}
			constraint, constraintErr := version.NewConstraint(strings.Join(versionConstraints, ","))
			if constraintErr != nil {
				return nil, constraintErr
			}
			result := constraint.Check(firstParsed)
			return result, nil
		}))
	MustAddFunction(NewWithPositionalArgs("padding", 4, true, func(args ...interface{}) (interface{}, error) {
		// padding('Test String', 'A', 50, 'prefix') // will pad "Test String" up to 50 characters with "A" as padding byte, prefixing it.
		bLen := 0
		switch value := args[2].(type) {
		case float64:
			bLen = int(value)
		case int:
			bLen = value
		default:
			strLen := toString(args[2])
			floatVal, err := strconv.ParseFloat(strLen, 64)
			if err != nil {
				return nil, err
			}
			bLen = int(floatVal)
		}
		if bLen == 0 {
			return nil, errkit.New("invalid padding length")
		}
		if bLen > maxGeneratedLength {
			return nil, errkit.New("padding length too large")
		}
		bByte := []byte(toString(args[1]))
		if len(bByte) == 0 {
			return nil, errkit.New("invalid padding byte")
		}
		bData := []byte(toString(args[0]))
		dataLen := len(bData)
		if dataLen >= bLen {
			return toString(bData), nil // Note: if given string is longer than the desired length, it will not be truncated
		}

		padMode, ok := args[3].(string)
		if !ok || (padMode != "prefix" && padMode != "suffix") {
			return nil, errkit.New("padding mode must be 'prefix' or 'suffix'")
		}

		paddingLen := bLen - dataLen
		padding := make([]byte, paddingLen)
		for i := 0; i < paddingLen; i++ {
			padding[i] = bByte[i%len(bByte)]
		}

		if padMode == "prefix" {
			return toString(append(padding, bData...)), nil
		} else { // suffix
			return toString(append(bData, padding...)), nil
		}
	}))

	MustAddFunction(NewWithSingleSignature("print_debug",
		"(args ...interface{})",
		false,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 1 {
				return nil, ErrInvalidDslFunction
			}
			if PrintDebugCallback != nil {
				if err := PrintDebugCallback(args...); err != nil {
					return nil, err
				}
			} else {
				gologger.Info().Msgf("print_debug value: %s", fmt.Sprint(args))
			}
			return true, nil
		}))
	MustAddFunction(NewWithPositionalArgs("to_number", 1, true, func(args ...interface{}) (interface{}, error) {
		argStr := toString(args[0])
		if govalidator.IsInt(argStr) {
			sint, err := strconv.Atoi(argStr)
			return float64(sint), err
		} else if govalidator.IsFloat(argStr) {
			sint, err := strconv.ParseFloat(argStr, 64)
			return float64(sint), err
		}
		return nil, fmt.Errorf("%v could not be converted to int", argStr)
	}))
	MustAddFunction(NewWithPositionalArgs("to_string", 1, true, func(args ...interface{}) (interface{}, error) {
		return toString(args[0]), nil
	}))
	MustAddFunction(NewWithPositionalArgs("to_bool", 1, true, func(args ...interface{}) (interface{}, error) {
		return toBool(args[0]), nil
	}))
	MustAddFunction(NewWithPositionalArgs("dec_to_hex", 1, true, func(args ...interface{}) (interface{}, error) {
		number, err := toInt64(args[0])
		if err == nil {
			hexNum := strconv.FormatInt(number, 16)
			return toString(hexNum), nil
		}
		return nil, fmt.Errorf("invalid number: %T", args[0])
	}))
	MustAddFunction(NewWithPositionalArgs("hex_to_dec", 1, true, func(args ...interface{}) (interface{}, error) {
		return stringNumberToDecimal(args, "0x", 16)
	}))
	MustAddFunction(NewWithPositionalArgs("oct_to_dec", 1, true, func(args ...interface{}) (interface{}, error) {
		return stringNumberToDecimal(args, "0o", 8)
	}))
	MustAddFunction(NewWithPositionalArgs("bin_to_dec", 1, true, func(args ...interface{}) (interface{}, error) {
		return stringNumberToDecimal(args, "0b", 2)
	}))
	MustAddFunction(NewWithSingleSignature("substr",
		"(str string, start int, optionalEnd int)",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}
			argStr := toString(args[0])
			if len(argStr) == 0 {
				return nil, errkit.New("empty string")
			}
			start, err := strconv.Atoi(toString(args[1]))
			if err != nil {
				return nil, errkit.Wrap(err, "invalid start position")
			}
			if start < 0 {
				return nil, errkit.New("negative start position")
			}
			if start > len(argStr) {
				return nil, errkit.New("start position bigger than slice length")
			}
			if len(args) == 2 {
				return argStr[start:], nil
			}

			end, err := strconv.Atoi(toString(args[2]))
			if err != nil {
				return nil, errkit.New("invalid end position")
			}
			if end < 0 {
				return nil, errkit.New("negative end position")
			}
			if end < start {
				return nil, errkit.New("end position before start")
			}
			if end > len(argStr) {
				return nil, errkit.New("end position bigger than slice length start")
			}
			return argStr[start:end], nil
		}))
	MustAddFunction(NewWithPositionalArgs("aes_cbc", 3, false, func(args ...interface{}) (interface{}, error) {
		bKey := []byte(toString(args[1]))
		bIV := []byte(toString(args[2]))
		plaintext := toString(args[0])
		bPlaintext := pkcs5padding([]byte(plaintext), aes.BlockSize, len(plaintext))
		// Dropping this error left block nil, and NewCBCEncrypter below then
		// dereferenced it, so any key that was not 16, 24 or 32 bytes took the
		// whole run down instead of reporting a bad key.
		block, err := aes.NewCipher(bKey)
		if err != nil {
			return nil, err
		}
		// NewCBCEncrypter panics on a mismatched IV, so check it here.
		if len(bIV) != aes.BlockSize {
			return nil, fmt.Errorf("iv must be %d bytes, got %d", aes.BlockSize, len(bIV))
		}
		ciphertext := make([]byte, len(bPlaintext))
		mode := cipher.NewCBCEncrypter(block, bIV)
		mode.CryptBlocks(ciphertext, bPlaintext)
		return ciphertext, nil
	}))
	MustAddFunction(NewWithPositionalArgs("aes_gcm", 2, false, func(args ...interface{}) (interface{}, error) {
		key := toString(args[0])
		value := toString(args[1])

		c, err := aes.NewCipher([]byte(key))
		if nil != err {
			return "", err
		}
		gcm, err := cipher.NewGCM(c)
		if nil != err {
			return "", err
		}

		nonce := make([]byte, gcm.NonceSize())

		if _, err = rand.Read(nonce); err != nil {
			return "", err
		}
		data := gcm.Seal(nonce, nonce, []byte(value), nil)
		return data, nil
	}))
	MustAddFunction(NewWithSingleSignature("generate_jwt",
		"(jsonString, algorithm, optionalSignature string, optionalMaxAgeUnix interface{}) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			var algorithm string
			var optionalSignature []byte
			var optionalMaxAgeUnix time.Time

			var signOpts []jwt.SignOption
			var jsonData jwt.Map

			argSize := len(args)

			if argSize < 2 || argSize > 4 {
				return nil, ErrInvalidDslFunction
			}
			jsonString := toString(args[0])

			err := json.Unmarshal([]byte(jsonString), &jsonData)
			if err != nil {
				return nil, err
			}

			var jwtAlgorithm jwt.Alg
			alg := toString(args[1])
			algorithm = strings.ToUpper(alg)

			switch algorithm {
			case "":
				jwtAlgorithm = jwt.NONE
			case "HS256":
				jwtAlgorithm = jwt.HS256
			case "HS384":
				jwtAlgorithm = jwt.HS384
			case "HS512":
				jwtAlgorithm = jwt.HS512
			case "RS256":
				jwtAlgorithm = jwt.RS256
			case "RS384":
				jwtAlgorithm = jwt.RS384
			case "RS512":
				jwtAlgorithm = jwt.RS512
			case "PS256":
				jwtAlgorithm = jwt.PS256
			case "PS384":
				jwtAlgorithm = jwt.PS384
			case "PS512":
				jwtAlgorithm = jwt.PS512
			case "ES256":
				jwtAlgorithm = jwt.ES256
			case "ES384":
				jwtAlgorithm = jwt.ES384
			case "ES512":
				jwtAlgorithm = jwt.ES512
			case "EDDSA":
				jwtAlgorithm = jwt.EdDSA
			}

			if isjwtAlgorithmNone(alg) {
				jwtAlgorithm = &algNONE{algValue: alg}
			}
			if jwtAlgorithm == nil {
				return nil, fmt.Errorf("invalid algorithm: %s", algorithm)
			}

			if argSize > 2 {
				optionalSignature = []byte(toString(args[2]))
			}

			if argSize > 3 {
				times := make([]interface{}, 2)
				times[0] = nil
				times[1] = args[3]

				optionalMaxAgeUnix, err = parseTimeOrNow(times)
				if err != nil {
					return nil, err
				}

				duration := time.Until(optionalMaxAgeUnix)
				signOpts = append(signOpts, jwt.MaxAge(duration))
			}

			return jwt.Sign(jwtAlgorithm, optionalSignature, jsonData, signOpts...)
		}))
	MustAddFunction(NewWithPositionalArgs("json_minify", 1, true, func(args ...interface{}) (interface{}, error) {
		data, err := decodeJSONLiteral(toString(args[0]))
		if err != nil {
			return nil, err
		}

		var buf bytes.Buffer
		encoder := json.NewEncoder(&buf)
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(data); err != nil {
			return nil, err
		}

		return strings.TrimSuffix(buf.String(), "\n"), nil
	}))
	MustAddFunction(NewWithPositionalArgs("json_prettify", 1, true, func(args ...interface{}) (interface{}, error) {
		var buf bytes.Buffer

		err := json.Indent(&buf, []byte(toString(args[0])), "", "    ")
		if err != nil {
			return nil, err
		}

		return buf.String(), nil
	}))
	MustAddFunction(NewWithPositionalArgs("ip_format", 2, true, func(args ...interface{}) (interface{}, error) {
		ipFormat, err := strconv.ParseInt(toString(args[1]), 10, 64)
		if err != nil {
			return nil, err
		}
		if ipFormat <= 0 || ipFormat > 11 {
			return nil, fmt.Errorf("invalid format, format must be in range 1-11")
		}
		formattedIps := mapcidr.AlterIP(toString(args[0]), []string{toString(args[1])}, 3, false)
		if len(formattedIps) == 0 {
			return nil, fmt.Errorf("no formatted IP returned")
		}
		return formattedIps[0], nil
	}))
	MustAddFunction(NewWithSingleSignature("llm_prompt",
		"(prompt string, optionalModel string, optionalJSON bool) string",
		false,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 1 {
				return nil, ErrInvalidDslFunction
			}

			prompt, ok := args[0].(string)
			if !ok {
				return nil, errors.New("invalid prompt")
			}

			// model and json are optional; an empty model lets the llm layer
			// apply its default (or the LLM_MODEL env override)
			var model string
			if len(args) >= 2 {
				if model, ok = args[1].(string); !ok {
					return nil, errors.New("invalid model")
				}
			}

			var asJSON bool
			if len(args) >= 3 {
				if asJSON, ok = args[2].(bool); !ok {
					return nil, errors.New("invalid json flag")
				}
			}

			return llm.QueryJSON(prompt, model, asJSON)
		}))
	MustAddFunction(NewWithPositionalArgs("unpack", 2, true, func(args ...interface{}) (interface{}, error) {
		// format as string (ref: https://docs.python.org/3/library/struct.html#format-characters)
		format, ok := args[0].(string)
		if !ok {
			return nil, errors.New("invalid format")
		}
		// binary packed data
		data, ok := args[1].(string)
		if !ok {
			return nil, errors.New("invalid data")
		}
		// convert flat format into slice (eg. ">I" => [">","I"])
		var formatParts []string
		for idx := range format {
			formatParts = append(formatParts, string(format[idx]))
		}
		// the dsl function supports unpacking only one type at a time
		unpackedData, err := gostruct.UnPack(formatParts, []byte(data))
		if len(unpackedData) > 0 {
			return unpackedData[0], err
		}
		return nil, errors.New("no result")
	}))
	MustAddFunction(NewWithSingleSignature("xor",
		"(args ...interface{}) interface{}",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, errors.New("at least two arguments needed")
			}

			inputs := make([][]byte, 0, len(args))
			maxLen := 0
			for _, arg := range args {
				var b []byte
				switch v := arg.(type) {
				case string:
					b = []byte(v)
				case []byte:
					b = v
				default:
					return nil, fmt.Errorf("invalid argument type %T", arg)
				}
				if len(b) == 0 {
					return nil, errors.New("empty arguments are not allowed")
				}
				inputs = append(inputs, b)
				if len(b) > maxLen {
					maxLen = len(b)
				}
			}

			result := make([]byte, maxLen)
			for i := 0; i < maxLen; i++ {
				for _, b := range inputs {
					result[i] ^= b[i%len(b)]
				}
			}

			return result, nil
		}))
	MustAddFunction(NewWithSingleSignature("public_ip",
		"() string",
		true,
		func(args ...interface{}) (interface{}, error) {
			publicIP := GetPublicIP()
			if publicIP == "" {
				return nil, errors.New("could not retrieve public ip")
			}
			return publicIP, nil
		}))

	MustAddFunction(NewWithPositionalArgs("jarm", 1, true, func(args ...interface{}) (interface{}, error) {
		host, ok := args[0].(string)
		if !ok {
			return nil, errors.New("invalid target")
		}
		hostname, portRaw, err := net.SplitHostPort(host)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portRaw)
		if err != nil {
			return nil, err
		}
		// pick the first available proxy from common env vars (case-insensitive)
		proxy := jarmProxyFromEnvironment()
		return coalesceJARM(proxy+"\x00"+host, func() (string, error) {
			if proxy != "" {
				socks5Dialer, err := connpool.NewCreateSOCKS5Dialer(proxy)
				if err != nil {
					return "", err
				}
				return jarm.HashWithDialer(socks5Dialer, hostname, port, 10)
			}
			return jarm.HashWithDialer(nil, hostname, port, 10)
		})
	}))

	MustAddFunction(NewWithSingleSignature("count",
		"(str, substr string) int",
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) < 2 {
				return nil, ErrInvalidDslFunction
			}

			str := toString(args[0])
			substr := toString(args[1])

			return strings.Count(str, substr), nil
		},
	))

	MustAddFunction(NewWithSingleSignature("to_title",
		"(s, optionalLang string) string",
		true,
		func(args ...interface{}) (interface{}, error) {
			var lang = language.Und
			var s string
			var err error

			argSize := len(args)
			if argSize < 1 {
				return nil, ErrInvalidDslFunction
			}
			s = toString(args[0])

			if argSize >= 2 {
				lang, err = language.Parse(toString(args[1]))
				if err != nil {
					lang = language.Und
				}
			}

			return cases.Title(lang).String(s), nil
		},
	))

	MustAddFunction(NewWithSingleSignature("cookie_unsign",
		"(s string) string", false,
		func(args ...interface{}) (interface{}, error) {
			argSize := len(args)
			if argSize < 1 {
				return nil, ErrInvalidDslFunction
			}
			s := toString(args[0])

			wl := monster.NewWordlist()
			if err := wl.LoadDefault(); err != nil {
				return s, errors.New("could not load default wordlist")
			}

			c := monster.NewCookie(s)
			if !c.Decode() {
				return s, errors.New("could not decode cookie")
			}

			if cookie, ok := c.Unsign(wl, 100); ok {
				return string(cookie), nil
			}

			return s, errors.New("could not unsign cookie")
		},
	))

	MustAddFunction(NewWithPositionalArgs("gzip_mtime", 1, true, func(args ...interface{}) (interface{}, error) {
		if len(args) == 0 {
			return nil, ErrInvalidDslFunction
		}

		argData := toString(args[0])
		readLimit := DefaultMaxDecompressionSize

		reader, err := gzip.NewReader(io.LimitReader(strings.NewReader(argData), readLimit))
		if err != nil {
			return "", err
		}

		var mtime int64
		if !reader.ModTime.IsZero() {
			mtime = reader.ModTime.Unix()
		}
		_ = reader.Close()

		return float64(mtime), nil
	}))

	MustAddFunction(NewWithPositionalArgs("rsa_encrypt",
		2,
		true,
		func(args ...interface{}) (interface{}, error) {
			if len(args) != 2 {
				return nil, errors.New("rsa_encrypt expects 2 arguments: plaintext, pemPublicKey")
			}

			plaintext, ok1 := args[0].(string)
			publicKeyPem, ok2 := args[1].(string)

			if !ok1 || !ok2 {
				return nil, errors.New("invalid arguments")
			}

			block, _ := pem.Decode([]byte(publicKeyPem))
			if block == nil {
				return nil, errors.New("invalid PEM format")
			}

			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, err
			}

			rsaPub, ok := pub.(*rsa.PublicKey)
			if !ok {
				return nil, errors.New("not an RSA public key")
			}

			// Templates expect PKCS #1 v1.5 ciphertext. Go 1.26 deprecates this primitive.
			ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, []byte(plaintext)) //nolint:staticcheck // SA1019
			if err != nil {
				return nil, fmt.Errorf("RSA encryption failed: %w", err)
			}
			return base64.StdEncoding.EncodeToString(ciphertext), nil
		}),
	)

	registerWappalyzerFunction()
	registerXPathFunction()
	registerJQFunction()

	DefaultHelperFunctions = HelperFunctions()
	FunctionNames = GetFunctionNames(DefaultHelperFunctions)
}

// Helper function to generate function signatures for faker functions
func getFakerSignature(info gofakeit.Info) string {
	var params []string
	for _, p := range info.Params {
		params = append(params, fmt.Sprintf("%s %s", p.Field, p.Type))
	}
	return fmt.Sprintf("(%s) %s", strings.Join(params, ", "), info.Output)
}

func NewWithSingleSignature(name, signature string, cacheable bool, logic govaluate.ExpressionFunction) dslFunction {
	return NewWithMultipleSignatures(name, []string{signature}, cacheable, logic)
}

func NewWithMultipleSignatures(name string, signatures []string, cacheable bool, expr govaluate.ExpressionFunction) dslFunction {
	function := dslFunction{
		Name:               name,
		Signatures:         signatures,
		ExpressionFunction: expr,
		IsCacheable:        cacheable,
	}

	return function
}

func NewWithPositionalArgs(name string, numberOfArgs int, cacheable bool, expr govaluate.ExpressionFunction) dslFunction {
	function := dslFunction{
		Name:               name,
		NumberOfArgs:       numberOfArgs,
		ExpressionFunction: expr,
		IsCacheable:        cacheable,
	}
	return function
}

// FakerFunctions returns the faker functions
//
// Note: It does not support backwards compatibility for function names
func FakerFunctions() map[string]govaluate.ExpressionFunction {
	funcs := make(map[string]govaluate.ExpressionFunction)
	slug.CustomSub = map[string]string{" ": "_"}

	for _, fInfo := range gofakeit.FuncLookups {
		// NOTE(dwisiswant0): Skipping function because it not callable or the
		// output is not printable.
		hasSliceParam := false
		for _, p := range fInfo.Params {
			if strings.Contains(p.Type, "[]") {
				hasSliceParam = true
				break
			}
		}
		if hasSliceParam {
			continue
		}
		if strings.Contains(fInfo.Output, "map") {
			continue
		}

		funcName := "rand_" + slug.Make(fInfo.Display)
		fakerFunc := func(fInfo gofakeit.Info) func(args ...any) (any, error) {
			return func(args ...any) (any, error) {
				// Set function and params. Unlike gofakeit's CLI, args holds only the
				// params, not the function name, so they map to fInfo.Params 1:1.
				params := gofakeit.NewMapParams()
				paramsLen := len(fInfo.Params)
				argsLen := len(args)
				if argsLen != paramsLen {
					return nil, fmt.Errorf("expected %d arguments, got %d", paramsLen, argsLen)
				}

				// Map each argument to its param field
				for i, p := range fInfo.Params {
					params.Add(p.Field, toString(args[i]))
				}

				value, err := fInfo.Generate(faker, params, &fInfo)
				if err != nil {
					return "", fmt.Errorf("faker error: %w", err)
				}

				return value, nil
			}
		}

		// Register the function with the DSL
		f := fakerFunc(fInfo)
		err := addFakerFunction(NewWithSingleSignature(
			funcName, getFakerSignature(fInfo), false, f,
		))
		if err != nil && !errors.Is(err, errDuplicateFunc) {
			panic(fmt.Errorf("%w (faker)", err))
		}
		funcs[funcName] = f
	}

	return funcs
}

// HelperFunctions returns the dsl helper functions
func HelperFunctions() map[string]govaluate.ExpressionFunction {
	helperFunctions := make(map[string]govaluate.ExpressionFunction)

	for _, function := range functions {
		helperFunctions[function.Name] = function.Exec
		// for backwards compatibility
		helperFunctions[strings.ReplaceAll(function.Name, "_", "")] = function.Exec
	}

	return helperFunctions
}

// AddMultiSignatureHelperFunction allows creation of additional helper functions to be supported with templates
// Deprecated: Use AddFunction(NewWithMultipleSignatures(...)) - kept for backward compatibility
func AddMultiSignatureHelperFunction(key string, signatureparts []string, cacheable bool, value func(args ...interface{}) (interface{}, error)) error {
	function := NewWithMultipleSignatures(key, signatureparts, cacheable, value)
	return AddFunction(function)
}

func GetFunctionNames(helperFunctions map[string]govaluate.ExpressionFunction) []string {
	return maputils.GetKeys(helperFunctions)
}

// GetPrintableDslFunctionSignatures returns the function signatures for the
// default DSL functions
func GetPrintableDslFunctionSignatures(noColor bool) string {
	if noColor {
		return aggregate(getDslFunctionSignatures(functions))
	}
	return aggregate(colorizeDslFunctionSignatures(functions))
}

// GetPrintableFakerDslFunctionSignatures returns the function signatures for
// the faker functions.
//
// Note: [FakerFunctions] must be called first to populate the functions
// map with the faker functions.
func GetPrintableFakerDslFunctionSignatures(noColor bool) string {
	if noColor {
		return aggregate(getDslFunctionSignatures(fakerFunctions))
	}
	return aggregate(colorizeDslFunctionSignatures(fakerFunctions))
}

func getDslFunctionSignatures(funcs []dslFunction) []string {
	var result []string
	for _, f := range funcs {
		result = append(result, f.GetSignatures()...)
	}
	return result
}

func colorizeDslFunctionSignatures(funcs []dslFunction) []string {
	signatures := getDslFunctionSignatures(funcs)

	colorToOrange := func(value string) string {
		return aurora.Index(208, value).String()
	}

	result := make([]string, 0, len(signatures))

	for _, signature := range signatures {
		subMatchSlices := funcSignatureRegex.FindAllStringSubmatch(signature, -1)
		if len(subMatchSlices) != 1 {
			result = append(result, signature)
			continue
		}
		matches := subMatchSlices[0]
		if len(matches) != 5 {
			result = append(result, signature)
			continue
		}

		functionParameters := strings.Split(matches[2], ",")

		var coloredParameterAndTypes []string
		for _, functionParameter := range functionParameters {
			functionParameter = strings.TrimSpace(functionParameter)
			paramAndType := strings.Split(functionParameter, " ")
			if len(paramAndType) == 1 {
				coloredParameterAndTypes = append(coloredParameterAndTypes, paramAndType[0])
			} else if len(paramAndType) == 2 {
				coloredParameterAndTypes = append(coloredParameterAndTypes, fmt.Sprintf("%s %s", paramAndType[0], colorToOrange(paramAndType[1])))
			}
		}

		highlightedParams := strings.TrimSpace(fmt.Sprintf("%s %s", strings.Join(coloredParameterAndTypes, ", "), colorToOrange(matches[3])))
		colorizedDslSignature := fmt.Sprintf("%s(%s)%s", aurora.BrightYellow(matches[1]).String(), highlightedParams, colorToOrange(matches[4]))

		result = append(result, colorizedDslSignature)
	}

	return result
}
