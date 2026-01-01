#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import requests
import time
import json
import hashlib
import math
import re
import argparse


class SrunPortal:
    def __init__(self, host="202.194.116.116", ac_id="5"):
        self.host = host
        self.base_url = f"http://{host}"
        self.ac_id = ac_id
        self.headers = {
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0",
        }
        self.session = requests.Session()

    # --- 核心加密算法 (Srun xEncode) ---
    def _xencode(self, msg, key):
        if msg == "": return ""

        def ordat(msg, idx):
            return ord(msg[idx]) if len(msg) > idx else 0

        def sencode(msg, key):
            l = len(msg)
            pwd = []
            for i in range(0, l, 4):
                pwd.append(ordat(msg, i) | ordat(msg, i + 1) << 8 | ordat(msg, i + 2) << 16 | ordat(msg, i + 3) << 24)
            if key: pwd.append(l)
            return pwd

        def lencode(msg, key):
            l = len(msg)
            ll = (l - 1) << 2
            for i in range(0, l):
                msg[i] = chr(msg[i] & 0xff) + chr(msg[i] >> 8 & 0xff) + chr(msg[i] >> 16 & 0xff) + chr(
                    msg[i] >> 24 & 0xff)
            return "".join(msg)[0:ll] if key else "".join(msg)

        v, k = sencode(msg, True), sencode(key, False)
        if len(k) < 4: k += [0] * (4 - len(k))
        n, z, y, c = len(v) - 1, v[len(v) - 1], v[0], 0x9e3779b9
        q = math.floor(6 + 52 / (n + 1))
        d = 0
        while 0 < q:
            d = d + c & 0xffffffff
            e = d >> 2 & 3
            for p in range(n):
                y = v[p + 1]
                m = z >> 5 ^ y << 2
                m += ((y >> 3 ^ z << 4) ^ (d ^ y))
                m += (k[(p & 3) ^ e] ^ z)
                v[p] = v[p] + m & 0xffffffff
                z = v[p]
                p += 1
            y = v[0]
            m = z >> 5 ^ y << 2
            m += ((y >> 3 ^ z << 4) ^ (d ^ y))
            m += (k[(n & 3) ^ e] ^ z)
            v[n] = v[n] + m & 0xffffffff
            z = v[n]
            q -= 1
        return lencode(v, False)

    def _get_base64(self, msg):
        _ALPHA = "LVoJPiCN2R8G90yg+hmFHuacZ1OWMnrsSTXkYpUq/3dlbfKwv6xztjI7DeBE45QA"
        x = []
        for i in range(0, len(msg) - len(msg) % 3, 3):
            b10 = (ord(msg[i]) << 16) | (ord(msg[i + 1]) << 8) | ord(msg[i + 2])
            x.extend([_ALPHA[b10 >> 18], _ALPHA[(b10 >> 12) & 63], _ALPHA[(b10 >> 6) & 63], _ALPHA[b10 & 63]])
        if len(msg) % 3 == 1:
            b10 = ord(msg[-1]) << 16
            x.extend([_ALPHA[b10 >> 18], _ALPHA[(b10 >> 12) & 63], "=", "="])
        elif len(msg) % 3 == 2:
            b10 = (ord(msg[-2]) << 16) | (ord(msg[-1]) << 8)
            x.extend([_ALPHA[b10 >> 18], _ALPHA[(b10 >> 12) & 63], _ALPHA[(b10 >> 6) & 63], "="])
        return "".join(x)

    def _jsonp_parse(self, text):
        content = re.search(r'callback\((.*)\)', text)
        return json.loads(content.group(1)) if content else {"error": "parse_error", "res": text}

    # --- API 接口 ---
    def get_info(self):
        url = f"{self.base_url}/cgi-bin/rad_user_info"
        try:
            res = self.session.get(url, params={"callback": "callback", "_": int(time.time() * 1000)}, timeout=5)
            return self._jsonp_parse(res.text)
        except Exception as e:
            return {"error": "network_error", "error_msg": str(e)}

    def get_challenge(self, username):
        url = f"{self.base_url}/cgi-bin/get_challenge"
        try:
            res = self.session.get(url,
                                   params={"callback": "callback", "username": username, "_": int(time.time() * 1000)},
                                   timeout=5)
            return self._jsonp_parse(res.text)
        except Exception as e:
            return {"error": "network_error", "error_msg": str(e)}

    def login(self, username, password):
        cha = self.get_challenge(username)
        if not cha or cha.get("res") != "ok":
            return {"error": "challenge_fail", "error_msg": "无法获取令牌"}

        token, ip = cha["challenge"], cha["client_ip"]
        hmd5 = hashlib.md5((password + token).encode()).hexdigest()
        info_json = json.dumps(
            {"username": username, "password": password, "ip": ip, "acid": self.ac_id, "enc_ver": "srun_bx1"})
        info_str = "{SRBX1}" + self._get_base64(self._xencode(info_json, token))

        chkstr = f"{token}{username}{token}{hmd5}{token}{self.ac_id}{token}{ip}{token}200{token}1{token}{info_str}"

        params = {
            "callback": "callback", "action": "login", "username": username, "password": "{MD5}" + hmd5,
            "ac_id": self.ac_id, "ip": ip, "chksum": hashlib.sha1(chkstr.encode()).hexdigest(),
            "info": info_str, "n": "200", "type": "1", "os": "Linux", "name": "Linux", "_": int(time.time() * 1000)
        }
        res = self.session.get(f"{self.base_url}/cgi-bin/srun_portal", params=params)
        return self._jsonp_parse(res.text)

    def logout(self, username="", ip=""):
        params = {
            "callback": "callback", "action": "logout",
            "ac_id": self.ac_id, "ip": ip, "username": username,
            "_": int(time.time() * 1000)
        }
        res = self.session.get(f"{self.base_url}/cgi-bin/srun_portal", params=params)
        return self._jsonp_parse(res.text)


# --- 辅助显示 ---
def format_flux(bytes_val):
    b = int(bytes_val)
    if b > 1024 ** 3: return f"{b / 1024 ** 3:.2f} GB"
    if b > 1024 ** 2: return f"{b / 1024 ** 2:.2f} MB"
    return f"{b / 1024:.2f} KB"


def format_time(seconds):
    h, m = divmod(int(seconds), 3600)
    m, s = divmod(m, 60)
    return f"{h:02d}:{m:02d}:{s:02d}"


# --- 主程序 ---
def main():
    parser = argparse.ArgumentParser(description="烟台大学 Srun 网络认证 CLI")
    subparsers = parser.add_subparsers(dest="command")

    # Login 子命令
    login_p = subparsers.add_parser("login", help="执行登录")
    login_p.add_argument("-u", "--user", required=True, help="用户名")
    login_p.add_argument("-p", "--password", required=True, help="密码")

    # Logout 子命令
    subparsers.add_parser("logout", help="自动查询并注销当前账号")

    # Info 子命令
    subparsers.add_parser("info", help="查看当前详情")

    parser.add_argument("--json", action="store_true", help="输出原始 JSON 数据")
    args = parser.parse_args()

    portal = SrunPortal()

    if args.command == "info":
        data = portal.get_info()
        if args.json:
            print(json.dumps(data, ensure_ascii=False))
        else:
            if data.get("error") == "ok":
                print(f"状态: 在线")
                print(f"账号: {data.get('user_name')}")
                print(f"IP: {data.get('online_ip')}")
                print(f"流量: {format_flux(data.get('sum_bytes', 0))}")
                print(f"时长: {format_time(data.get('sum_seconds', 0))}")
                print(f"余额: {data.get('user_balance')} 元")
            else:
                print("状态: 离线")

    elif args.command == "login":
        res = portal.login(args.user, args.password)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            if res.get("error") == "ok":
                print("登录成功！")
                # 登录后展示详情
                info = portal.get_info()
                if info.get("error") == "ok":
                    print(f"当前IP: {info['online_ip']} | 余额: {info['user_balance']} 元")
            else:
                print(f"登录失败: {res.get('error_msg', '未知错误')}")

    elif args.command == "logout":
        info = portal.get_info()
        if info.get("error") != "ok":
            if args.json:
                print(json.dumps(info))
            else:
                print("当前未在线。")
            return

        user, ip = info['user_name'], info['online_ip']
        if not args.json: print(f"正在下线账号: {user}...")

        res = portal.logout(user, ip)
        if args.json:
            print(json.dumps(res, ensure_ascii=False))
        else:
            if res.get("error") == "ok":
                print(
                    f"注销成功。本次统计 -> 流量: {format_flux(info['sum_bytes'])}, 时长: {format_time(info['sum_seconds'])}")
            else:
                print(f"注销失败: {res.get('error_msg')}")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()