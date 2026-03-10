#    PyJeruth
#    Copyright (C) 2026  Adam 'Hoikas' Johnson <AdamJohnso AT gmail DOT com>
#
#    This program is free software: you can redistribute it and/or modify
#    it under the terms of the GNU Affero General Public License as published by
#    the Free Software Foundation, either version 3 of the License, or
#    (at your option) any later version.
#
#    This program is distributed in the hope that it will be useful,
#    but WITHOUT ANY WARRANTY; without even the implied warranty of
#    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
#    GNU Affero General Public License for more details.
#
#    You should have received a copy of the GNU Affero General Public License
#    along with this program.  If not, see <http://www.gnu.org/licenses/>.

from dataclasses import dataclass
import enum
from ipaddress import IPv4Address
from typing import *
from uuid import UUID

from pyjeruth.moul.protocol import fields as net_fields


class Auth2CliMsgType(enum.IntEnum):
    @staticmethod
    def _generate_next_value_(name: str, start: int, count: int, last_values: list[int]) -> int:
        if last_values:
            return last_values[-1] + 1
        return count

    # Global
    PingReply = enum.auto()
    ServerAddr = enum.auto()
    NotifyNewBuild = enum.auto()

    # Client
    ClientRegisterReply = enum.auto()

    # Account
    AcctLoginReply = enum.auto()
    AcctData = enum.auto()
    AcctPlayerInfo = enum.auto()
    AcctSetPlayerReply = enum.auto()
    AcctCreateReply = enum.auto()
    AcctChangePasswordReply = enum.auto()
    AcctSetRolesReply = enum.auto()
    AcctSetBillingTypeReply = enum.auto()
    AcctActivateReply = enum.auto()
    AcctCreateFromKeyReply = enum.auto()

    # Player
    PlayerList = enum.auto()
    PlayerChat = enum.auto()
    PlayerCreateReply = enum.auto()
    PlayerDeleteReply = enum.auto()
    UpgradeVisitorReply = enum.auto()
    SetPlayerBanStatusReply = enum.auto()
    ChangePlayerNameReply = enum.auto()
    SendFriendInviteReply = enum.auto()

    # Friends
    FriendNotify = enum.auto()

    # Vault
    VaultNodeCreated = enum.auto()
    VaultNodeFetched = enum.auto()
    VaultNodeChanged = enum.auto()
    VaultNodeDeleted = enum.auto()
    VaultNodeAdded = enum.auto()
    VaultNodeRemoved = enum.auto()
    VaultNodeRefsFetched = enum.auto()
    VaultInitAgeReply = enum.auto()
    VaultNodeFindReply = enum.auto()
    VaultSaveNodeReply = enum.auto()
    VaultAddNodeReply = enum.auto()
    VaultRemoveNodeReply = enum.auto()

    # Ages
    AgeReply = enum.auto()

    # File-related
    FileListReply = enum.auto()
    FileDownloadChunk = enum.auto()

    # Game
    PropagateBuffer = enum.auto()

    # Admin
    KickedOff = enum.auto()

    # Public ages
    PublicAgeList = enum.auto()

    # Score
    ScoreCreateReply = enum.auto()
    ScoreDeleteReply = enum.auto()
    ScoreGetScoresReply = enum.auto()
    ScoreAddPointsReply = enum.auto()
    ScoreTransferPointsReply = enum.auto()
    ScoreSetPointsReply = enum.auto()
    ScoreGetRanksReply = enum.auto()

    AccountExistsReply = enum.auto()

    # Extension messages
    AgeReplyEx = 0x1000
    ScoreGetHighScoresReply = enum.auto()
    ServerCaps = enum.auto()


@dataclass
class Auth2CliMsg(net_fields.NetMsg):
    msg_id: int = net_fields.msg_id()


@dataclass(kw_only=True)
class AuthPingReply(Auth2CliMsg):
    msg_type: ClassVar[Auth2CliMsgType] = Auth2CliMsgType.PingReply
    ping_time: int = net_fields.integer()
    trans_id: int = net_fields.trans_id()
    payload: bytes = net_fields.variable_buffer()


@dataclass(kw_only=True)
class AuthServerAddr(Auth2CliMsg):
    msg_type: ClassVar[Auth2CliMsgType] = Auth2CliMsgType.ServerAddr
    server_address: IPv4Address = net_fields.ipv4address()
    token: UUID = net_fields.uuid()


@dataclass(kw_only=True)
class AuthClientRegisterReply(Auth2CliMsg):
    msg_type: ClassVar[Auth2CliMsgType] = Auth2CliMsgType.ClientRegisterReply
    server_challenge: int = net_fields.integer()


@dataclass(kw_only=True)
class AuthServerCaps(Auth2CliMsg):
    msg_type: ClassVar[Auth2CliMsgType] = Auth2CliMsgType.ServerCaps
    buffer: bytes = net_fields.variable_buffer()
