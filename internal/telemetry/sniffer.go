package telemetry

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"egress-controller/internal/firewall"

	nflog "github.com/florianl/go-nflog/v2"
)

type PacketLog struct {
	Timestamp     time.Time `json:"timestamp"`
	Action        string    `json:"action"`
	SourceIP      string    `json:"source_ip"`
	SourceName    string    `json:"source_name"`
	DestIP        string    `json:"dest_ip"`
	DestPort      string    `json:"dest_port"`
	Protocol      string    `json:"protocol"`
	MatchedDomain string    `json:"matched_domain"`
	MismatchAlert bool      `json:"mismatch_alert"`
}

type Collector struct {
	mu      sync.RWMutex
	logs    []PacketLog
	maxSize int
	fw      *firewall.Manager
}

func NewCollector(fw *firewall.Manager, maxSize int) *Collector {
	return &Collector{
		logs:    make([]PacketLog, 0, maxSize),
		maxSize: maxSize,
		fw:      fw,
	}
}

func (c *Collector) Start() {
	go c.listenGroup(firewall.NFLogGroupDrop, "DROP")
	go c.listenGroup(firewall.NFLogGroupBypass, "BYPASS")
}

func (c *Collector) listenGroup(group uint16, action string) {
	config := nflog.Config{
		Group:    group,
		Copymode: nflog.CopyPacket,
		Bufsize:  128,
	}

	for {
		nf, err := nflog.Open(&config)
		if err != nil {
			log.Printf("NFLOG open error (group %d): %v — retrying in 5s", group, err)
			time.Sleep(5 * time.Second)
			continue
		}

		ctx, cancel := context.WithCancel(context.Background())
		err = nf.RegisterWithErrorFunc(ctx,
			func(attrs nflog.Attribute) int {
				if attrs.Payload != nil {
					// Determine action from prefix if available
					actionToUse := action
					if attrs.Prefix != nil {
						switch {
						case strings.Contains(*attrs.Prefix, "EGRESS_DROP"):
							actionToUse = "DROP"
						case strings.Contains(*attrs.Prefix, "EGRESS_DNS"):
							actionToUse = "DNS"
						case strings.Contains(*attrs.Prefix, "EGRESS_BYPASS"):
							actionToUse = "BYPASS"
						}
					}
					c.handlePacket(*attrs.Payload, actionToUse)
				}
				return 0
			},
			func(e error) int {
				log.Printf("NFLOG socket error (group %d): %v", group, e)
				cancel()
				return 0
			},
		)
		if err != nil {
			log.Printf("NFLOG register error (group %d): %v", group, err)
			_ = nf.Close()
			time.Sleep(5 * time.Second)
			continue
		}

		<-ctx.Done()
		_ = nf.Close()
		time.Sleep(2 * time.Second)
	}
}

// handlePacket parses IPv4 header and extracts source/dest IP, protocol, dest port
func (c *Collector) handlePacket(payload []byte, action string) {
	if len(payload) < 20 {
		return
	}

	version := payload[0] >> 4
	if version != 4 {
		return
	}

	ihl := int(payload[0]&0x0F) * 4
	if len(payload) < ihl {
		return
	}

	protoNum := payload[9]
	srcIP := net.IP(payload[12:16]).String()
	dstIP := net.IP(payload[16:20]).String()

	protoName := fmt.Sprintf("PROTO-%d", protoNum)
	dstPort := ""

	switch protoNum {
	case 6: // TCP
		protoName = "TCP"
		if len(payload) >= ihl+4 {
			dstPort = fmt.Sprintf("%d", binary.BigEndian.Uint16(payload[ihl+2:ihl+4]))
		}
	case 17: // UDP
		protoName = "UDP"
		if len(payload) >= ihl+4 {
			dstPort = fmt.Sprintf("%d", binary.BigEndian.Uint16(payload[ihl+2:ihl+4]))
		}
	case 1: // ICMP
		protoName = "ICMP"
	}

	srcName := srcIP
	if names, err := net.LookupAddr(srcIP); err == nil && len(names) > 0 {
		srcName = names[0]
	} else if srcIP == "127.0.0.1" {
		srcName = "shared-namespace (odoo_web/cron)"
	}

	matchedDomain, mismatchAlert := c.fw.CheckDomainMismatch(dstIP)
	if action != "DROP" {
		mismatchAlert = false
	}

	entry := PacketLog{
		Timestamp:     time.Now(),
		Action:        action,
		SourceIP:      srcIP,
		SourceName:    srcName,
		DestIP:        dstIP,
		DestPort:      dstPort,
		Protocol:      protoName,
		MatchedDomain: matchedDomain,
		MismatchAlert: mismatchAlert,
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.logs) >= c.maxSize {
		c.logs = append(c.logs[1:], entry)
	} else {
		c.logs = append(c.logs, entry)
	}
}

func (c *Collector) GetLogs(filterAction string) []PacketLog {
	c.mu.RLock()
	defer c.mu.RUnlock()
	var res []PacketLog
	for i := len(c.logs) - 1; i >= 0; i-- {
		if filterAction == "" || c.logs[i].Action == filterAction {
			res = append(res, c.logs[i])
		}
	}
	return res
}

func (c *Collector) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.logs = c.logs[:0]
}
