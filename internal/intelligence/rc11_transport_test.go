package intelligence

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestRC11ProviderDialBlocksMetadataAndAllowsLocalModels(t *testing.T) {
	for _,address:=range []string{"169.254.169.254:80","169.254.1.1:443","[fe80::1]:80","[::ffff:169.254.169.254]:80"} {
		if c,err:=dialProvider(context.Background(),"tcp",address);err==nil {c.Close();t.Fatal("link-local dial allowed",address)}
	}
	s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){w.Write([]byte(`{"ok":true}`))}));defer s.Close()
	c:=NewHTTPClient();defer c.CloseIdleConnections()
	r,err:=c.Get(s.URL);if err!=nil{t.Fatal(err)};r.Body.Close()
}

func TestRC11BudgetDeniedBeforeAnyHTTPAttempt(t *testing.T) {
	var received,counted atomic.Int32
	s:=httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){received.Add(1);w.Write([]byte(`{"ok":true}`))}));defer s.Close()
	ctx:=WithRequestCounter(context.Background(),func(){counted.Add(1)})
	ctx=WithRequestGate(ctx,func()error{return errors.New("daily allowance exhausted")})
	var out map[string]any;c:=NewHTTPClient();defer c.CloseIdleConnections()
	err:=Post(ctx,c,Provider{Endpoint:s.URL,TimeoutMS:1000},map[string]string{"test":"fixture"},&out)
	if err==nil || received.Load()!=0 || counted.Load()!=0 {t.Fatal("denied request sent or counted",err,received.Load(),counted.Load())}
}
