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
from typing import *
from uuid import UUID

from pyjeruth.moul.protocol import fields as net_fields

class Cli2AuthMsgType(enum.IntEnum):
    @staticmethod
    def _generate_next_value_(name: str, start: int, count: int, last_values: list[int]) -> int:
        if last_values:
            return last_values[-1] + 1
        return count

    # Global
    PingRequest = enum.auto()

    # Client
    ClientRegisterRequest = enum.auto()
    ClientSetCCRLevel = enum.auto()

    # Account
    AcctLoginRequest = enum.auto()
    AcctSetEulaVersion = enum.auto()
    AcctSetDataRequest = enum.auto()
    AcctSetPlayerRequest = enum.auto()
    AcctCreateRequest = enum.auto()
    AcctChangePasswordRequest = enum.auto()
    AcctSetRolesRequest = enum.auto()
    AcctSetBillingTypeRequest = enum.auto()
    AcctActivateRequest = enum.auto()
    AcctCreateFromKeyRequest = enum.auto()

    # Player
    PlayerDeleteRequest = enum.auto()
    PlayerUndeleteRequest = enum.auto()
    PlayerSelectRequest = enum.auto()
    PlayerRenameRequest = enum.auto()
    PlayerCreateRequest = enum.auto()
    PlayerSetStatus = enum.auto()
    PlayerChat = enum.auto()
    UpgradeVisitorRequest = enum.auto()
    SetPlayerBanStatusRequest = enum.auto()
    KickPlayer = enum.auto()
    ChangePlayerNameRequest = enum.auto()
    SendFriendInviteRequest = enum.auto()

    # Vault
    VaultNodeCreate = enum.auto()
    VaultNodeFetch = enum.auto()
    VaultNodeSave = enum.auto()
    VaultNodeDelete = enum.auto()
    VaultNodeAdd = enum.auto()
    VaultNodeRemove = enum.auto()
    VaultFetchNodeRefs = enum.auto()
    VaultInitAgeRequest = enum.auto()
    VaultNodeFind = enum.auto()
    VaultSetSeen = enum.auto()
    VaultSendNode = enum.auto()

    # Ages
    AgeRequest = enum.auto()

    # File-related
    FileListRequest = enum.auto()
    FileDownloadRequest = enum.auto()
    FileDownloadChunkAck = enum.auto()

    # Game
    PropagateBuffer = enum.auto()

    # Public ages
    GetPublicAgeList = enum.auto()
    SetAgePublic = enum.auto()

    # Log Messages
    LogPythonTraceback = enum.auto()
    LogStackDump = enum.auto()
    LogClientDebuggerConnect = enum.auto()

    # Score
    ScoreCreate = enum.auto()
    ScoreDelete = enum.auto()
    ScoreGetScores = enum.auto()
    ScoreAddPoints = enum.auto()
    ScoreTransferPoints = enum.auto()
    ScoreSetPoints = enum.auto()
    ScoreGetRanks = enum.auto()

    AccountExistsRequest = enum.auto()

    # Extension messages
    AgeRequestEx = 0x1000
    ScoreGetHighScores = enum.auto()


@dataclass(kw_only=True)
class Cli2AuthConnect(net_fields.NetMsg):
    msg_size: int = net_fields.msg_size()
    token: UUID = net_fields.uuid()


@dataclass
class Cli2AuthMsg(net_fields.NetMsg):
    msg_id: Cli2AuthMsgType = net_fields.msg_id()


@dataclass(kw_only=True)
class AuthPingRequest(Cli2AuthMsg):
    msg_type: ClassVar[Cli2AuthMsgType] = Cli2AuthMsgType.PingRequest
    ping_time: int = net_fields.integer()
    trans_id: int = net_fields.trans_id()
    payload: bytes = net_fields.variable_buffer()


@dataclass(kw_only=True)
class AuthClientRegisterRequest(Cli2AuthMsg):
    msg_type: ClassVar[Cli2AuthMsgType] = Cli2AuthMsgType.ClientRegisterRequest
    build_id: int = net_fields.integer()
