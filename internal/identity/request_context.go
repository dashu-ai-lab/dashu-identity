package identity

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"regexp"
	"strings"
)

// 本文件承载入口请求号之外的 W3C 追踪上下文装配点：只接续可信 mTLS 上游的
// 有效上下文，不可信来源一律重建；追踪元数据只作诊断，不参与身份、授权或幂等判定。
// 追踪上下文与幂等键域互不引用，重建结果不改变租户、环境或调用方判定。
// 入站 traceparent 的格式与来源分开核验，任一不满足都不得沿用自报值。
// 出站头只承载本入口确认的上下文，不转发上游原始诊断字段集合。
// 随机段由密码学随机源生成，失败关闭而不退回固定或可预测标识。

// W3C 上下文格式、随机段长度与 tracestate 上限集中具名声明。
const (
	// 版本与采样标志固定为 W3C 首版及采样态，不接受自报版本漂移。
	traceVersion = "00"
	traceFlags   = "01"
	// 随机段长度按 W3C 规定：trace-id 16 字节、parent-id 8 字节。
	traceIDBytes  = 16
	parentIDBytes = 8
	// tracestate 只作厂商扩展接续，超长值整段丢弃而不截断。
	maxTraceState  = 512
	traceIDHexLen  = 32
	parentIDHexLen = 16
	// 全零标识不是有效上下文，出现即按无效来源重建。
	traceZeroIDText = "00000000000000000000000000000000"
	traceZeroParent = "0000000000000000"
)

// 格式判定严格限定版本、小写十六进制段与两位标志位。
var w3cTraceparent = regexp.MustCompile(`^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`)

type traceContextKey struct{}

// TraceContext 是本次入口确认的追踪上下文，Trusted 表示来自已验证上游而非自报。
type TraceContext struct {
	// Traceparent 是本入口确认要接续的唯一 W3C 上下文串。
	Traceparent string
	// Tracestate 只在可信上游且合规时非空，不参与任何判权。
	Tracestate string
	// Trusted 仅表示上下文来源已验证，不代表调用方已获业务授权。
	Trusted bool
}

// TraceContextFrom 取出入口已重建的上下文，下游只用于诊断接续。
// 取不到时返回零值，调用方须自行判定是否重建，不伪造可信标记。
// 该值不携带租户、会话、受众或幂等键，不能替代授权输入。
func TraceContextFrom(ctx context.Context) TraceContext {
	// 私有键类型保证只有本包能写入该上下文值。
	value, _ := ctx.Value(traceContextKey{}).(TraceContext)
	return value
}

// trustedTracePeer 只把已完成证书链验证的 mTLS 对端视为可信上游。
// 普通 Header、反代自报服务身份或未验证 TLS 都不能取得该资格。
func trustedTracePeer(r *http.Request) bool {
	return r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0
}

// rebuildTraceContext 校验入站 W3C 上下文；无效或来源不可信时重建新上下文。
// tracestate 只在可信且长度合规时接续，其他情况一律不带入下游。
func rebuildTraceContext(r *http.Request) TraceContext {
	// 只取单值头，多值 traceparent 与 tracestate 不按顺序隐式选取。
	// 全零 trace-id 或 parent-id 属于无效上下文，不得以可信名义接续。
	// 可信上游的 traceparent 合规时才允许接续，采样标志仍固定为采样态。
	parents := r.Header.Values("traceparent")
	states := r.Header.Values("tracestate")
	if trustedTracePeer(r) && len(parents) == 1 && w3cTraceparent.MatchString(parents[0]) &&
		parents[0][3:3+traceIDHexLen] != traceZeroIDText &&
		parents[0][3+traceIDHexLen+1:3+traceIDHexLen+1+parentIDHexLen] != traceZeroParent {
		context := TraceContext{Traceparent: parents[0], Trusted: true}
		if len(states) == 1 && len(states[0]) <= maxTraceState {
			context.Tracestate = states[0]
		}
		return context
	}
	// 可信判定、单值要求、格式与全零校验四项同时满足才接续原上下文。
	// tracestate 超限或多值时不接续，但已验证的 traceparent 仍可沿用。
	// 重建使用密码学随机 trace-id 与 parent-id，不沿用自报值。
	// 随机源失败按启动期同等口径失败关闭，不降级为固定标识。
	// 重建结果 Trusted 为假，避免下游把本服务新建上下文当作上游证明。
	var traceID [traceIDBytes]byte
	var parentID [parentIDBytes]byte
	if _, err := rand.Read(traceID[:]); err != nil {
		panic(err)
	}
	if _, err := rand.Read(parentID[:]); err != nil {
		panic(err)
	}
	return TraceContext{Traceparent: strings.Join([]string{traceVersion,
		hex.EncodeToString(traceID[:]), hex.EncodeToString(parentID[:]), traceFlags}, "-")}
}

// Apply 把已确认的上下文写到出站请求头，供逐跳建独立 Span 时接续。
// 出站只写诊断头，不复制 Authorization、DPoP 或幂等键等判权输入。
// 无效上下文一律不写，避免把格式错误传播给下游服务。
func (c TraceContext) Apply(header http.Header) {
	// 出站前复核格式，不把重建过程的中间态传播给下游。
	if !w3cTraceparent.MatchString(c.Traceparent) {
		return
	}
	// 先覆盖 traceparent 再清 tracestate，避免残留上游厂商扩展。
	// 只有长度合规的非空 tracestate 才重新写入，超限整段丢弃。
	header.Set("traceparent", c.Traceparent)
	header.Del("tracestate")
	if c.Tracestate != "" && len(c.Tracestate) <= maxTraceState {
		header.Set("tracestate", c.Tracestate)
	}
}
