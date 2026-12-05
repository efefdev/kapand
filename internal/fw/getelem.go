//go:build linux

package fw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/google/nftables"
	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Single-element lookup: google/nftables can only dump a whole set, which made Grant O(n) in live grants.
// The kernel answers a non-dump GETSETELEM with one key (Linux 4.15+) as a hash lookup, so the request is built by hand.

// errNoSingleGet means the kernel does not implement single-element get;
// callers fall back to a dump.
var errNoSingleGet = errors.New("kernel lacks single set element get")

// getElementRequest builds the netlink message asking for one element.
func getElementRequest(table, set string, key []byte) (netlink.Message, error) {
	value, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NFTA_DATA_VALUE, Data: key}})
	if err != nil {
		return netlink.Message{}, err
	}
	elem, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NLA_F_NESTED | unix.NFTA_SET_ELEM_KEY, Data: value}})
	if err != nil {
		return netlink.Message{}, err
	}
	list, err := netlink.MarshalAttributes([]netlink.Attribute{{Type: unix.NLA_F_NESTED | unix.NFTA_LIST_ELEM, Data: elem}})
	if err != nil {
		return netlink.Message{}, err
	}
	attrs, err := netlink.MarshalAttributes([]netlink.Attribute{
		{Type: unix.NFTA_SET_ELEM_LIST_TABLE, Data: []byte(table + "\x00")},
		{Type: unix.NFTA_SET_ELEM_LIST_SET, Data: []byte(set + "\x00")},
		{Type: unix.NLA_F_NESTED | unix.NFTA_SET_ELEM_LIST_ELEMENTS, Data: list},
	})
	if err != nil {
		return netlink.Message{}, err
	}
	return netlink.Message{
		Header: netlink.Header{
			Type: netlink.HeaderType(unix.NFNL_SUBSYS_NFTABLES<<8 | unix.NFT_MSG_GETSETELEM),
			// No NLM_F_DUMP (exact key lookup) and no NLM_F_ACK (a GET always answers with the element or an error).
			Flags: netlink.Request,
		},
		Data: append([]byte{unix.NFPROTO_INET, unix.NFNETLINK_V0, 0, 0}, attrs...),
	}, nil
}

func parseElementReply(m netlink.Message) (key []byte, expires time.Duration, err error) {
	if len(m.Data) < 4 {
		return nil, 0, errors.New("short set element reply")
	}
	ad, err := netlink.NewAttributeDecoder(m.Data[4:])
	if err != nil {
		return nil, 0, err
	}
	ad.ByteOrder = binary.BigEndian
	for ad.Next() {
		if ad.Type() != unix.NFTA_SET_ELEM_LIST_ELEMENTS {
			continue
		}
		ad.Nested(func(list *netlink.AttributeDecoder) error {
			for list.Next() {
				if list.Type() != unix.NFTA_LIST_ELEM {
					continue
				}
				list.Nested(func(e *netlink.AttributeDecoder) error {
					e.ByteOrder = binary.BigEndian
					for e.Next() {
						switch e.Type() {
						case unix.NFTA_SET_ELEM_KEY:
							e.Nested(func(v *netlink.AttributeDecoder) error {
								for v.Next() {
									if v.Type() == unix.NFTA_DATA_VALUE {
										key = bytes.Clone(v.Bytes())
									}
								}
								return nil
							})
						case unix.NFTA_SET_ELEM_EXPIRATION:
							expires = time.Duration(e.Uint64()) * time.Millisecond
						}
					}
					return nil
				})
			}
			return nil
		})
	}
	if err := ad.Err(); err != nil {
		return nil, 0, err
	}
	if key == nil {
		return nil, 0, errors.New("set element reply carries no key")
	}
	return key, expires, nil
}

// getElement looks up one element by key. An expired element not yet collected counts as absent.
func getElement(table, set string, key []byte) (left time.Duration, found bool, err error) {
	req, err := getElementRequest(table, set, key)
	if err != nil {
		return 0, false, err
	}
	conn, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		return 0, false, err
	}
	defer conn.Close()
	msgs, err := conn.Execute(req)
	switch {
	case errors.Is(err, unix.ENOENT):
		return 0, false, nil
	case errors.Is(err, unix.EOPNOTSUPP), errors.Is(err, unix.EINVAL):
		// Kernels before 4.15 only implement the dump; some reject GETSETELEM without NLM_F_DUMP with EINVAL.
		return 0, false, errNoSingleGet
	case err != nil:
		return 0, false, err
	}
	for _, m := range msgs {
		k, exp, err := parseElementReply(m)
		if err != nil {
			return 0, false, err
		}
		if bytes.Equal(k, key) {
			return exp, true, nil
		}
	}
	return 0, false, fmt.Errorf("set element reply did not contain the requested key")
}

func lookupElement(table, set string, key []byte) (time.Duration, bool, error) {
	left, found, err := getElement(table, set, key)
	if !errors.Is(err, errNoSingleGet) {
		return left, found, err
	}
	c, err := newConn()
	if err != nil {
		return 0, false, err
	}
	return findElement(c, setRef(table, set), key)
}

func findElement(c *nftables.Conn, set *nftables.Set, key []byte) (time.Duration, bool, error) {
	elems, err := c.GetSetElements(set)
	if err != nil {
		return 0, false, err
	}
	for _, e := range elems {
		if bytes.Equal(e.Key, key) {
			return e.Expires, true, nil
		}
	}
	return 0, false, nil
}
