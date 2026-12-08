#!/usr/bin/env python3
"""Open a GNS3 link packet-capture stream directly in Wireshark.

This bypasses the GNS3 WebClient pack.  It is intended for GNS3 Web UI users
on macOS whose browser-to-WebClient protocol handler is unreliable.
"""

import argparse
import json
import os
import select
import subprocess
import sys
from typing import Dict, Iterable, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import HTTPBasicAuthHandler, HTTPPasswordMgrWithDefaultRealm, build_opener, Request


DEFAULT_SERVER = "http://gns3-b10.st.ie.u-ryukyu.ac.jp:80"
WIRESHARK = "/Applications/Wireshark.app/Contents/MacOS/Wireshark"


def choose(items: Iterable[Tuple[str, str]], prompt: str) -> Optional[str]:
    """Print a numbered choice menu and return its identifier."""
    choices = list(items)
    if not choices:
        print("選択できる項目がありません。")
        return None
    for number, (_, label) in enumerate(choices, start=1):
        print(f"  {number:>2}: {label}")
    while True:
        answer = input(f"{prompt}（q で終了）: ").strip().lower()
        if answer in {"q", "quit", "exit"}:
            return None
        try:
            return choices[int(answer) - 1][0]
        except (ValueError, IndexError):
            print("番号を入力してください。")


def make_opener(server: str, username: Optional[str], password: Optional[str]):
    if not username:
        return build_opener()
    manager = HTTPPasswordMgrWithDefaultRealm()
    manager.add_password(None, server, username, password or "")
    return build_opener(HTTPBasicAuthHandler(manager))


def get_json(opener, url: str):
    request = Request(url, headers={"Accept": "application/json"})
    with opener.open(request, timeout=15) as response:
        return json.load(response)


def post_empty(opener, url: str):
    """Call a GNS3 action endpoint that does not require a request body."""
    request = Request(url, data=b"", method="POST")
    with opener.open(request, timeout=15) as response:
        return response.status


def parse_pcap_url(value: str) -> Tuple[str, Optional[str], Optional[str]]:
    """Extract server, project ID and link ID from a gns3+pcap URL."""
    parsed = urlsplit(value)
    if parsed.scheme != "gns3+pcap" or not parsed.netloc:
        raise ValueError("gns3+pcap:// で始まるURLを指定してください。")
    query = parse_qs(parsed.query)
    return (
        f"http://{parsed.netloc}",
        query.get("project_id", [None])[0],
        query.get("link_id", [None])[0],
    )


def link_label(link: Dict, names: Dict[str, str]) -> str:
    ends = []
    for endpoint in link.get("nodes", []):
        node_name = names.get(endpoint.get("node_id"), endpoint.get("node_id", "不明なノード"))
        port = endpoint.get("label", {}).get("text") or f"port {endpoint.get('port_number', '?')}"
        ends.append(f"{node_name}:{port}")
    return "  ↔  ".join(ends) or link.get("link_id", "不明なリンク")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="GNS3のリンクを選択し、キャプチャを直接Wiresharkで開きます。"
    )
    parser.add_argument("--server", default=DEFAULT_SERVER, help=f"GNS3 Server URL（既定: {DEFAULT_SERVER}）")
    parser.add_argument("--project", help="プロジェクトUUID。指定しない場合は一覧から選びます。")
    parser.add_argument("--link", help="リンクUUID。指定しない場合は一覧から選びます。")
    parser.add_argument("--url", help="GNS3 Web UI が生成した gns3+pcap:// URL")
    parser.add_argument("--user", help="GNS3 APIのユーザー名（認証が必要な場合のみ）")
    parser.add_argument("--password", help="GNS3 APIのパスワード（認証が必要な場合のみ）")
    args = parser.parse_args()

    server = args.server.rstrip("/")
    project_id, link_id = args.project, args.link
    if args.url:
        try:
            server, url_project, url_link = parse_pcap_url(args.url)
        except ValueError as error:
            parser.error(str(error))
        project_id = project_id or url_project
        link_id = link_id or url_link

    if not os.path.isfile(WIRESHARK):
        print(f"Wiresharkが見つかりません: {WIRESHARK}", file=sys.stderr)
        return 2

    opener = make_opener(server, args.user, args.password)
    try:
        projects = get_json(opener, f"{server}/v2/projects")
        if not project_id:
            project_id = choose(
                [(project["project_id"], f"{project['name']}  [{project.get('status', 'unknown')}]") for project in projects],
                "プロジェクト番号",
            )
            if not project_id:
                return 0
        selected_project = next(
            (project for project in projects if project.get("project_id") == project_id),
            None,
        )
        if selected_project is None:
            print(f"指定されたプロジェクトが見つかりません: {project_id}", file=sys.stderr)
            return 2

        nodes = get_json(opener, f"{server}/v2/projects/{project_id}/nodes")
        links = get_json(opener, f"{server}/v2/projects/{project_id}/links")
    except (HTTPError, URLError, TimeoutError, json.JSONDecodeError) as error:
        print(f"GNS3 Serverへ接続できません: {error}", file=sys.stderr)
        return 1

    names = {node["node_id"]: node.get("name", node["node_id"]) for node in nodes}
    if not link_id:
        link_id = choose(
            [(link["link_id"], link_label(link, names)) for link in links],
            "キャプチャするリンク番号",
        )
        if not link_id:
            return 0

    selected = next((link for link in links if link.get("link_id") == link_id), None)
    if selected is None:
        print(f"指定されたリンクが見つかりません: {link_id}", file=sys.stderr)
        return 2
    title = link_label(selected, names)
    # This course server is GNS3 2.2.  In the v2 API, capture must first be
    # enabled through start_capture, then read from /pcap.  The /capture/stream
    # endpoint exists only in the v3 API and returns 404 on this server.
    capture_base = f"{server}/v2/projects/{project_id}/links/{link_id}"
    start_url = f"{capture_base}/start_capture"
    stream_url = f"{capture_base}/pcap"
    wireshark = None
    capture_started_here = False
    try:
        try:
            post_empty(opener, start_url)
            capture_started_here = True
            print("GNS3 Serverでキャプチャを開始しました。")
        except HTTPError as error:
            if error.code != 409:
                raise
            # Another GNS3 client may already have enabled this link's capture.
            # In that case, connect to it but do not stop it when this script exits.
            print("このリンクのキャプチャは既に開始されています。既存のストリームへ接続します。")
        # Keep an idle stream open: a lab may not emit packets immediately.
        with opener.open(Request(stream_url), timeout=None) as response:
            # Do not start Wireshark unless GNS3 has actually supplied a PCAP
            # header.  This replaces Wireshark's unhelpful "pipe magic" error
            # with a useful explanation when a project or link is inactive.
            first_chunk = response.read(24)
            pcap_magic = (
                b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",  # PCAP
                b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",  # nanosecond PCAP
                b"\x0a\x0d\x0d\x0a",                         # PCAPNG
            )
            if not first_chunk:
                print(
                    "GNS3が空のキャプチャストリームを返しました。"
                    "プロジェクトを開き、両端のノードを起動してから、"
                    "実際に接続されているリンクを選んでください。",
                    file=sys.stderr,
                )
                return 1
            if not first_chunk.startswith(pcap_magic):
                preview = first_chunk.decode("utf-8", errors="replace").strip()
                print(
                    f"GNS3がPCAPデータではない応答を返しました: {preview or '(内容なし)'}",
                    file=sys.stderr,
                )
                return 1

            print(f"Wiresharkを起動しています: {title}")
            print("停止するには、このターミナルで Control+C を押してください。")
            wireshark = subprocess.Popen(
                [WIRESHARK, "-o", f"gui.window_title:{title}", "-k", "-S", "-l", "-i", "-"],
                stdin=subprocess.PIPE,
            )
            if wireshark.stdin is None:
                raise BrokenPipeError("Wiresharkへの入力パイプを開けません")
            wireshark.stdin.write(first_chunk)
            wireshark.stdin.flush()
            while True:
                if wireshark.poll() is not None:
                    break
                readable, _, _ = select.select([response], [], [], 0.5)
                if wireshark.poll() is not None:
                    break
                if not readable:
                    continue
                chunk = response.read1(65536)
                if not chunk:
                    break
                wireshark.stdin.write(chunk)
                wireshark.stdin.flush()
            if wireshark.poll() is not None:
                print("Wiresharkが終了したため、キャプチャを停止します。")
                return 0 if wireshark.returncode == 0 else 1
    except KeyboardInterrupt:
        print("\nキャプチャを停止しました。")
    except (HTTPError, URLError, TimeoutError, BrokenPipeError) as error:
        print(f"キャプチャストリームを開けません: {error}", file=sys.stderr)
        return 1
    finally:
        if wireshark and wireshark.stdin:
            try:
                wireshark.stdin.close()
            except BrokenPipeError:
                pass
        if capture_started_here:
            try:
                post_empty(opener, f"{capture_base}/stop_capture")
                print("GNS3 Serverのキャプチャを停止しました。")
            except (HTTPError, URLError, TimeoutError):
                pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
