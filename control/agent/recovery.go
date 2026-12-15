package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io/fs"
	"regexp"
	"strings"

	"github.com/curu-labs/vbot-controld/control/runner/protocol"
)

// FailureKind describes what the adapter knows about an unsuccessful call.
// Text from a website, a tool or the model is never an authority on this.
type FailureKind string

const (
	FailureInvalid     FailureKind = "invalid_arguments"
	FailureTransient   FailureKind = "transient"
	FailureMissing     FailureKind = "missing_capability"
	FailureUnavailable FailureKind = "unavailable"
	FailureAuth        FailureKind = "access_required"
	FailureNotFound    FailureKind = "not_found"
	FailureDenied      FailureKind = "denied"
	FailureCancelled   FailureKind = "cancelled"
	FailureUnknown     FailureKind = "unknown"
	FailureUnconfirmed FailureKind = "write_unconfirmed"
	failureNeedsRead   FailureKind = "needs_file_read"
)

// ToolFailure preserves an adapter classification across preflight and execution.
type ToolFailure struct {
	Kind FailureKind
	Err  error
}

func (e *ToolFailure) Error() string { return e.Err.Error() }
func (e *ToolFailure) Unwrap() error { return e.Err }

func classifyFailure(err error) FailureKind {
	var timeout interface{ Timeout() bool }
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	var denied *DeniedError
	var rpc *protocol.RpcError
	var adapter *ToolFailure
	switch {
	case errors.As(err, &adapter):
		return adapter.Kind
	case errors.Is(err, context.Canceled):
		return FailureCancelled
	case errors.As(err, &denied):
		return FailureDenied
	case errors.Is(err, fs.ErrPermission):
		return FailureAuth
	case errors.Is(err, fs.ErrNotExist):
		return FailureNotFound
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return FailureTransient
	case errors.As(err, &syntax), errors.As(err, &mismatch):
		return FailureInvalid
	case errors.As(err, &rpc):
		switch rpc.Code {
		case protocol.CodeInvalidParams:
			return FailureInvalid
		case protocol.CodeMethodNotFound:
			return FailureMissing
		}
	}
	return FailureUnknown
}

const (
	readReview   = "（系统复查）回到用户原本要的结果。遵守指定来源与时限，检查已有材料和获准的等价来源。能做的先做，用 send 交付有依据的部分，确实受阻就说明缺什么以及可行的下一步。不要只转述报错。"
	readFallback = "这次查询没有取得可核实的结果，相关结论仍待确认。可以先核对查询范围，或稍后再查。"
)

// Bounded to the current wake. Only a known read can hold a user-facing
// reply for review. A fingerprint prevents replaying the identical uncertain
// write even if the model changes its call ID or JSON key order.
type recoveryState struct {
	pending   bool
	lastError string
	failure   FailureKind
	attempts  map[[32]byte]FailureKind
	needsRead map[[32]byte]string
	cloudWait map[[32]byte]bool
}

// The registration can arrive before the current model step finishes.
// Only calls that never reached the primary computer become eligible again.
func (s *recoveryState) computerReady() {
	for key := range s.cloudWait {
		if s.attempts[key] == FailureUnavailable {
			delete(s.attempts, key)
		}
	}
	s.cloudWait = nil
}

func (s *recoveryState) clearReview() {
	s.pending, s.lastError, s.failure = false, "", ""
}

func (s *recoveryState) hint() string {
	switch s.failure {
	case "":
		return ""
	case FailureInvalid:
		return "对照当前参数定义自行纠正，删去非必需问题。不要让用户修复调用格式。"
	case FailureTransient:
		return "请求超时或暂时不可用。先用现有材料，不超出用户限定的来源和时限。仅只读请求可酌情重试一次。"
	case FailureUnavailable:
		return "依赖当前不可用。先处理不依赖它的文本、附件或其他独立步骤，说明受影响的部分。"
	case failureNeedsRead:
		return "文件尚未写入。先读取目标文件并核对最新内容，再决定是否继续修改。"
	case FailureNotFound:
		return "未查到目标。核对工作区、范围、筛选和分页。覆盖范围不清时不要断言不存在。"
	case FailureMissing:
		return "当前工具列表没有该操作。先用现有材料和已提供的能力。不要假设重新授权能增加功能。"
	case FailureAuth:
		return "访问需要授权。先做不依赖它的部分，确有必要才请求最小权限。尊重用户的拒绝。"
	case FailureCancelled, FailureDenied:
		return "相关动作已取消或被拒绝。停止该动作，不得换工具或委托同事绕过。"
	case FailureUnconfirmed:
		return "操作可能已生效。按目标对象或请求标识只读核对回执。未确认前不得重发、另路提交或声称成功。"
	default:
		return "失败原因尚未确认。不要假定缺少授权。检查已有材料和获准的等价路径，先交付能核实的部分。"
	}
}

func (s *recoveryState) observe(res Result, status string) {
	if !res.IsError {
		if status == "pending_question" || status == "pending_approval" {
			s.clearReview()
		}
		return
	}
	switch res.Failure {
	case FailureDenied, FailureCancelled, FailureUnconfirmed:
		s.clearReview()
	case FailureUnknown:
		if s.failure != "" {
			return
		}
	}
	s.failure = res.Failure
}

func attemptKey(c Call) [32]byte {
	// UseNumber avoids collapsing distinct large integer IDs to one float.
	args := c.Args
	var value any
	decoder := json.NewDecoder(bytes.NewReader(args))
	decoder.UseNumber()
	if decoder.Decode(&value) == nil {
		if normalized, err := json.Marshal(value); err == nil {
			args = normalized
		}
	}
	return sha256.Sum256(append([]byte(c.Name+"\x00"), args...))
}

func (s *recoveryState) blocked(c Call) *Result {
	if len(s.attempts) == 0 {
		return nil
	}
	switch failure := s.attempts[attemptKey(c)]; failure {
	case "", FailureTransient:
		return nil
	case FailureUnconfirmed:
		return &Result{IsError: true, Failure: failure, Output: "前次操作结果仍未确认，未重复提交。请先只读核对。"}
	case failureNeedsRead:
		return &Result{IsError: true, Failure: failure, Output: "写入前需先读取目标文件并核对内容。未再次写入。"}
	default:
		return &Result{IsError: true, Failure: failure, Output: "相同请求已失败，本次未重复执行。请核对参数或交付已核实的部分。"}
	}
}

func (g gated) readOnly() bool {
	if g.in.Op != "" {
		op, ok := protocol.Ops().Lookup(g.in.Op)
		return ok && op.Effect == protocol.EffectNone
	}
	return g.in.Effect == protocol.EffectNone
}

func (st *runState) recordAttempt(c Call, g gated, res *Result) {
	read := g.readOnly()
	s := &st.recovery
	if !res.IsError {
		if g.in.Op == "fs.read" && g.in.Device == nil {
			path := filePath(c.Args)
			for key, required := range s.needsRead {
				if required != "" && path == required && s.attempts[key] == failureNeedsRead {
					delete(s.attempts, key)
					s.needsRead[key] = "" // One correction per write, even if the file keeps changing.
				}
			}
		}
		if read && s.pending {
			s.clearReview()
		}
		if len(s.attempts) > 0 {
			delete(s.attempts, attemptKey(c))
		}
		return
	}
	switch {
	case res.Failure == FailureDenied, res.Failure == FailureCancelled:
	case res.Failure == failureNeedsRead:
		if s.needsRead == nil {
			s.needsRead = make(map[[32]byte]string)
		}
		key := attemptKey(c)
		if _, seen := s.needsRead[key]; !seen {
			s.needsRead[key] = filePath(c.Args)
		}
	case !read && (res.Failure == FailureUnavailable || res.Failure == FailureAuth):
		// The adapter verified a pre-dispatch failure or a credential rejection.
	case !read:
		res.Failure = FailureUnconfirmed
	default:
		if res.Failure == "" {
			res.Failure = FailureUnknown
		}
		if st.owed || st.spoke {
			s.pending = true
			s.lastError = strings.TrimSpace(res.Output)
		}
	}
	s.remember(c, res.Failure)
}

func (s *recoveryState) remember(c Call, failure FailureKind) {
	if s.attempts == nil {
		s.attempts = make(map[[32]byte]FailureKind)
	}
	key := attemptKey(c)
	// Only one retry of an identical transient read. No automatic execution:
	// the model can choose another source or stop immediately instead.
	if failure == FailureTransient && s.attempts[key] != "" {
		s.attempts[key] = FailureUnknown
	} else {
		s.attempts[key] = failure
	}
}

// Match only a bare error echo or a short failure statement. A reply with
// evidence, a limitation or a concrete next step need not follow a template.
var bareFailure = regexp.MustCompile(`(?i)^(?:[\p{L}\p{N}_. -]{0,16}(?:失败了?|超时了?|不可用|未连接|无法访问|无权限|出错了?|failed|timed out|unavailable)|(?:无法|不能|未能)(?:查询|获取|读取|访问|完成|继续|处理)[\p{L}\p{N}_. -]{0,10})(?:[，, ]*(?:请)?稍后(?:再试|重试))?[。.!！]?\z`)

func (s *recoveryState) onlyError(text string) bool {
	return text == s.lastError || bareFailure.MatchString(text)
}

// A failed read and an unanswered user message share one review budget.
// Never echo raw tool output to the user if the review produced no answer.
func (r *Runtime) reportReadFailure(ctx context.Context, st *runState) error {
	args, _ := json.Marshal(map[string]string{"recipient": recipientUser, "text": readFallback})
	res := r.toolSend(ctx, st, Call{Name: ToolSend, Args: args})
	if res.IsError {
		return errors.New(res.Output)
	}
	return nil
}
