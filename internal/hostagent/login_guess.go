package hostagent

import (
	"path"
	"strings"
	"time"
)

// Many sites never say that a password was wrong. WordPress and most PHP back
// offices serve the login page again with a 200, and counting 401 and 403 alone
// sees nothing there. What a guessing program cannot hide is its shape: the
// login address and next to nothing else, over and over, with the same answer
// each time.
const (
	// loginSameReplySlack is how far two answers may differ and still be the same
	// page: a wrong-password page repeats the user name back.
	loginSameReplySlack = 32
	// loginGuessMemory is how long after a burst a different answer still belongs
	// to it.
	loginGuessMemory = 10 * time.Minute
)

type loginSign int

const (
	loginQuiet loginSign = iota
	loginRefused
	loginSameReply
	loginAnswerChanged
)

// loginForm reports a path whose last step is a sign-in. It is narrower than
// loginPath, which is only ever used together with an explicit refusal: a page
// that waits for a QR code to be scanned, or asks whether a session is still
// alive, gets the same answer every second and is nobody guessing.
func loginForm(p string) bool {
	p = strings.ToLower(p)
	step := path.Base(p)
	if name := strings.TrimSuffix(step, path.Ext(step)); name == "index" || name == "submit" {
		step = path.Base(path.Dir(p))
	}
	for _, waiting := range []string{"qr", "scan", "status", "state", "poll", "wait", "captcha", "code"} {
		if strings.Contains(step, waiting) {
			return false
		}
	}
	for _, word := range []string{"login", "signin", "sign-in", "sign_in", "logon"} {
		if strings.Contains(step, word) {
			return true
		}
	}
	// WordPress takes the same password over XML-RPC.
	return step == "xmlrpc.php"
}

// observeLogin counts one line towards the source's one-minute window and says
// what it completes, at most once per window.
func (client *ClientObservation) observeLogin(ev Event) loginSign {
	// One address written in several ways is one address, and fetching robots.txt
	// in between does not make a visitor of a program.
	p := path.Clean("/" + ev.Path)
	form := loginForm(p)
	if !form && ev.HTTPStatus < 400 && !staticFile.MatchString(p) {
		client.LoginOthers++
	}
	refused := (ev.HTTPStatus == 401 || ev.HTTPStatus == 403) && loginPath.MatchString(ev.Path)
	where := sensorID("login", strings.ToLower(ev.VHost), p)
	if refused {
		client.LoginFailures++
		if client.LoginFailures < loginFailureBurst || client.LoginAlerted {
			return loginQuiet
		}
		client.LoginAlerted = true
		client.LoginGuessed, client.LoginGuessedAt, client.LoginGuessedStatus = ev.Time, where, ev.HTTPStatus
		return loginRefused
	}
	if !form || !strings.EqualFold(ev.Method, "POST") {
		return loginQuiet
	}
	if client.answerChanged(ev, where) {
		client.LoginGuessed, client.LoginGuessedAt, client.LoginGuessedStatus = time.Time{}, "", 0
		return loginAnswerChanged
	}
	// A 200 of unknown length says nothing. A permanent redirect is the web
	// server moving the visitor to https; the password was never looked at.
	page := ev.HTTPStatus == 200 && ev.ReplyBytes > 0
	if !page && ev.HTTPStatus != 302 && ev.HTTPStatus != 303 {
		return loginQuiet
	}
	slack := max(loginSameReplySlack, client.LoginReply/20)
	same := client.LoginReplyAt == where && client.LoginReplyStatus == ev.HTTPStatus &&
		ev.ReplyBytes >= client.LoginReply-slack && ev.ReplyBytes <= client.LoginReply+slack
	switch {
	case same:
		client.LoginSame++
	case client.LoginSame < 3:
		// The first answers may be the odd ones out. Follow the later ones.
		client.LoginReplyAt, client.LoginReplyStatus, client.LoginReply, client.LoginSame = where, ev.HTTPStatus, ev.ReplyBytes, 1
	}
	// An office behind one address, or a script that signs in before each call,
	// is served other pages as well. A guessing program hardly is.
	if client.LoginSame < loginFailureBurst || client.LoginOthers > client.LoginSame/2 || client.LoginAlerted {
		return loginQuiet
	}
	client.LoginAlerted = true
	client.LoginGuessed, client.LoginGuessedAt, client.LoginGuessedStatus = ev.Time, where, ev.HTTPStatus
	return loginSameReply
}

// answerChanged reports the reply a guessing program is waiting for: after a
// run of refusals the same address lets it through, or after a run of login
// pages it is sent on to somewhere else. A site that redirects either way
// gives no such sign, and nothing is claimed about it.
func (client *ClientObservation) answerChanged(ev Event, where string) bool {
	if client.LoginGuessed.IsZero() || client.LoginGuessedAt != where || ev.Time.Sub(client.LoginGuessed) > loginGuessMemory {
		return false
	}
	redirect := ev.HTTPStatus == 302 || ev.HTTPStatus == 303
	switch client.LoginGuessedStatus {
	case 401, 403:
		return redirect || ev.HTTPStatus >= 200 && ev.HTTPStatus < 300
	case 200:
		return redirect
	}
	return false
}

// startLoginWindow clears what belongs to one minute and keeps what a later
// answer is compared with.
func (client *ClientObservation) startLoginWindow() {
	client.LoginFailures, client.LoginAlerted = 0, false
	client.LoginOthers, client.LoginSame = 0, 0
	client.LoginReplyAt, client.LoginReplyStatus, client.LoginReply = "", 0, 0
}

// describe turns a sign into the event that is reported, with how loudly.
func (sign loginSign) describe(ev Event) (Event, string) {
	switch sign {
	case loginRefused:
		ev.Kind, ev.Pattern, ev.Summary = "web_login_failure", "login_failure_burst", "同一来源一分钟内多次登录失败；像程序在猜密码，不是人输错了几次"
		return ev, "medium"
	case loginSameReply:
		ev.Kind, ev.Pattern, ev.Summary = "web_login_failure", "login_same_reply", "同一来源一分钟内反复提交登录，网站每次都给出几乎一样的回应；像程序在猜密码，不是人输错了几次"
		ev.Detail = "这个网站没有用 401 或 403 说明登录失败。判断依据是提交次数、回应的状态和大小，以及这个来源几乎没有访问别的页面。是否有人登录成功，请以网站自己的登录记录为准。"
		return ev, "medium"
	case loginAnswerChanged:
		ev.Kind, ev.Pattern, ev.Summary = webLoginAfterGuesses, "login_answer_changed", "同一来源连续猜登录密码之后，网站放行了一次；很像密码被猜中，需要马上核对"
		ev.Detail = "之前每次提交得到的都是同样的拒绝或登录页，这一次的回应不同。也可能是网站的防爆破功能把它转到了别的页面；请到网站后台核对这个时间有没有登录记录。"
		return ev, "high"
	}
	return ev, ""
}

const webLoginAfterGuesses = "web_login_after_failures"
