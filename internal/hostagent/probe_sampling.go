package hostagent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

type probeSamplingStatus struct {
	Available bool `json:"available"`
	At time.Time `json:"at"`
	Counters map[string]uint64 `json:"counters"`
	Detail string `json:"detail"`
}

func parseProbeCounters(raw []byte) (map[string]uint64,error) {
	var doc struct {NFTables []struct {Counter *struct {Family,Table,Name string;Packets uint64} `json:"counter"`} `json:"nftables"`}
	if err:=json.Unmarshal(raw,&doc);err!=nil{return nil,err}
	values:=map[string]uint64{}
	for _,v:=range doc.NFTables {if c:=v.Counter;c!=nil && c.Family=="inet" && c.Table==nftTable && strings.HasPrefix(c.Name,"probe_") {values[c.Name]=c.Packets}}
	for _,protocol:=range []string{"tcp","udp","icmp"} {for _,kind:=range []string{"eligible","source_pass","source_suppressed","emitted","global_suppressed"} {if _,ok:=values["probe_"+protocol+"_"+kind];!ok{return nil,fmt.Errorf("missing probe counter")}}}
	return values,nil
}

func (a *Agent) refreshProbeSampling(ctx context.Context,now time.Time) {
	a.mu.Lock();f,replay:=a.firewall,a.status.Replay;a.mu.Unlock()
	s:=&probeSamplingStatus{At:now,Detail:"探测日志限速计数不可读；不代表没有丢弃采样"}
	if f!=nil && !replay {
		b,err:=f.Runner.Run(ctx,[]string{"-j","list","counters","table","inet",nftTable},"")
		if err==nil {s.Counters,err=parseProbeCounters(b);s.Available=err==nil}
	}
	if s.Available {s.Detail="只限制日志副本，不丢弃业务包；每协议/地址族最多 4096 个来源、空闲 60 秒过期。source_suppressed 合计源速率超限或 meter 容量不足，global_suppressed 为全局日志上限；两者都会造成采样缺口。计数在防火墙表重建时重置。"}
	a.probeSampling.Store(s)
}

func (a *Agent) probeSamplingView() *probeSamplingStatus {
	if s:=a.probeSampling.Load();s!=nil{return s}
	return &probeSamplingStatus{Detail:"等待内核探测日志限速计数；尚未采样"}
}
