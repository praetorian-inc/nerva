// Copyright 2022 Praetorian Security, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package pluginutils

import (
	"errors"
	"fmt"
	"log"
	"net"
	"net/url"
	"syscall"
	"time"

	"github.com/praetorian-inc/nerva/pkg/plugins"
)

// ProbeBaseURL builds the URL from target because behind a proxy conn.RemoteAddr() is the proxy.
func ProbeBaseURL(scheme string, conn net.Conn, target plugins.Target) string {
	address := conn.RemoteAddr().String()
	if target.Address.IsValid() && target.Address.Port() != 0 {
		address = target.Address.String()
		if target.Address.Addr().IsUnspecified() && target.Host != "" {
			address = net.JoinHostPort(target.Host, fmt.Sprint(target.Address.Port()))
		}
	}
	return (&url.URL{Scheme: scheme, Host: address}).String()
}

func Send(conn net.Conn, data []byte, timeout time.Duration) error {
	// Try to set write deadline. On Linux, the kernel's SCTP implementation
	// doesn't support SO_SNDTIMEO (send timeout), which causes SetWriteDeadline
	// to return "operation not supported" error. This is a known kernel limitation,
	// not a bug in our code or the Go SCTP library.
	//
	// We log the error but proceed with the write operation anyway. The write will
	// still work correctly; it just won't have kernel-level timeout protection.
	// Most SCTP operations complete quickly, and application-level timeouts provide
	// adequate protection against hangs.
	//
	// See: https://man7.org/linux/man-pages/man7/sctp.7.html
	// SO_RCVTIMEO (read timeout) is supported, but SO_SNDTIMEO is not.
	err := conn.SetWriteDeadline(time.Now().Add(timeout))
	if err != nil {
		// Log the warning but don't fail the operation
		log.Printf("Warning: failed to set write deadline (may be SCTP): %v", err)
	}
	length, err := conn.Write(data)
	if err != nil {
		return &WriteError{WrappedError: err}
	}
	if length < len(data) {
		return &WriteError{
			WrappedError: fmt.Errorf(
				"Failed to write all bytes (%d bytes written, %d bytes expected)",
				length,
				len(data),
			),
		}
	}
	return nil
}

func Recv(conn net.Conn, timeout time.Duration) ([]byte, error) {
	response := make([]byte, 4096)
	// Try to set read deadline. On Linux, the kernel's SCTP implementation
	// may not fully support SO_RCVTIMEO (read timeout) via the Go SCTP library,
	// which can cause SetReadDeadline to return "operation not supported" error.
	//
	// We log the error but proceed with the read operation anyway. The read will
	// still work correctly; it just won't have kernel-level timeout protection.
	//
	// See: https://man7.org/linux/man-pages/man7/sctp.7.html
	err := conn.SetReadDeadline(time.Now().Add(timeout))
	if err != nil {
		log.Printf("Warning: failed to set read deadline (may be SCTP): %v", err)
	}
	length, err := conn.Read(response)
	if err != nil {
		var netErr net.Error
		if (errors.As(err, &netErr) && netErr.Timeout()) ||
			errors.Is(err, syscall.ECONNREFUSED) { // timeout error or connection refused
			return []byte{}, nil
		}
		return response[:length], &ReadError{
			Info:         fmt.Sprintf("partial read: %d bytes before error", length),
			WrappedError: err,
		}
	}
	return response[:length], nil
}

// RecvFrom receives a packet from an unconnected PacketConn (e.g., UDP listener).
// It returns the data, the source address of the packet, and an error.
func RecvFrom(conn net.PacketConn, timeout time.Duration) ([]byte, net.Addr, error) {
	response := make([]byte, 4096)

	err := conn.SetReadDeadline(time.Now().Add(timeout))
	if err != nil {
		return []byte{}, nil, &ReadTimeoutError{WrappedError: err}
	}

	// ReadFrom is used for PacketConn to get the data and the sender's address
	n, addr, err := conn.ReadFrom(response)
	if err != nil {
		var netErr net.Error
		// Handle timeout or connection refused (e.g., ICMP Port Unreachable)
		if (errors.As(err, &netErr) && netErr.Timeout()) ||
			errors.Is(err, syscall.ECONNREFUSED) {
			return []byte{}, nil, nil
		}

		return response[:n], addr, &ReadError{
			Info:         fmt.Sprintf("partial read: %d bytes before error", n),
			WrappedError: err,
		}
	}

	return response[:n], addr, nil
}

// SendTo sends data via an unconnected PacketConn to a specific address.
func SendTo(conn net.PacketConn, data []byte, addr net.Addr, timeout time.Duration) error {
	err := conn.SetWriteDeadline(time.Now().Add(timeout))
	if err != nil {
		return &WriteTimeoutError{WrappedError: err}
	}
	length, err := conn.WriteTo(data, addr)
	if err != nil {
		return &WriteError{WrappedError: err}
	}
	if length < len(data) {
		return &WriteError{
			WrappedError: fmt.Errorf(
				"Failed to write all bytes (%d bytes written, %d bytes expected)",
				length,
				len(data),
			),
		}
	}
	return nil
}

// SendRecvFrom sends data to conn's peer and receives the response from any
// source port, for protocols like TFTP where the server replies from a new port.
// A connected UDP socket drops such replies, so a direct *net.UDPConn is replaced
// by an unconnected socket. Any other conn may be proxied and is used as is.
func SendRecvFrom(conn net.Conn, data []byte, timeout time.Duration) ([]byte, error) {
	udpConn, ok := conn.(*net.UDPConn)
	if !ok {
		return SendRecv(conn, data, timeout)
	}

	pconn, err := net.ListenPacket("udp", ":0")
	if err != nil {
		return []byte{}, err
	}
	defer pconn.Close()

	if err := SendTo(pconn, data, udpConn.RemoteAddr(), timeout); err != nil {
		return []byte{}, err
	}
	response, _, err := RecvFrom(pconn, timeout)
	return response, err
}

func SendRecv(conn net.Conn, data []byte, timeout time.Duration) ([]byte, error) {
	err := Send(conn, data, timeout)
	if err != nil {
		return []byte{}, err
	}
	return Recv(conn, timeout)
}
