## Copyright 2019 Amazon.com, Inc. or its affiliates. All Rights Reserved.
## SPDX-License-Identifier: BSD-3-Clause

#
# Binpac for Microsoft TDS analyser.
# More information from https://docs.microsoft.com/en-us/openspecs/windows_protocols/ms-tds/b46a581a-39de-4745-b076-ec4dbb7d13ec
#

##############################
#         CONSTANTS          #
##############################

enum cmd_codes {
    SQL_BATCH               = 0x01,
    PRE_TDS7_LOGIN          = 0x02,
    REMOTE_PROCEDURE_CALL   = 0x03,
    RESPONSE                = 0x04,
    UNUSED                  = 0x05,
    ATTENTION_REQUEST       = 0x06,
    BULK_LOAD_DATA          = 0x07,
    TRANSACTION_MANAGER     = 0x0e,
    TDS5_QUERY              = 0x0F,
    TDS7_LOGIN              = 0x10,
    SSPI_MESSAGE            = 0x11,
    TDS7_PRELOGIN           = 0x12
    };

enum td7_major_versions {
    TDS_71 = 0x71,
    TDS_72 = 0x72,
    TDS_73 = 0x73,
    TDS_74 = 0x74
    };

##############################
##        RECORD TYPES       #
##############################

## All multiple byte fields are set in little endian order
## Packets are set in big endian order

type TDS_PDU(is_orig: bool) = case is_orig of {
    true  -> request    : TDS_Request;
    false -> response   : TDS_Response;
    } &byteorder=bigendian;

# switch for the request portion
type TDS_Request = record {
    header: TDS;
    data: case(header.command) of {
        TDS7_LOGIN              -> login                : TDS_LOGIN &restofdata;
        REMOTE_PROCEDURE_CALL   -> remoteProcedureCall  : TDS_RPC;
        SQL_BATCH               -> sqlBatch             : TDS_SQL_BATCH;
        default                 -> unknown              : bytestring &restofdata;
        };
    } &byteorder=bigendian;

# switch for the response portion
type TDS_Response = record {
    header: TDS;
    data: case(header.command) of {
        RESPONSE        -> response : TDS_RESPONSE;
        ##! SQL_BATCH   -> sqlBatch : TDS_SQL_BATCH;
        default         -> unknown  : bytestring &restofdata;
        };
    } &byteorder=bigendian;

type TDS = record {
    command         : uint8;
    status          : uint8;
    len             : uint16;
    channel         : uint16;
    packet_number   : uint8;
    window          : uint8;
    } &byteorder=bigendian;

type TDS_RPC = record {
    stream_header   : Stream_Header;
    name_len        : uint16 &byteorder=littleendian;
    procedure_name  : bytestring &length=name_len*2;
    option_flags    : uint16 &byteorder=littleendian;
    parameters      : bytestring &restofdata;
    } &byteorder=bigendian;

type TDS_SQL_BATCH = record {
    stream_header   : Stream_Header;
    query           : bytestring &restofdata;
    } &byteorder=bigendian;

type TDS7_LOGIN_HEADER = record {
    packet_len : uint32;
    tds_version_bytes: uint8[4];
    packet_size: uint32;
    client_version: uint32;
    client_pid: uint32;
    connection_id: uint32;
    option_flags_1: uint8;
    option_flags_2: uint8;
    sql_type_flags: uint8;
    reserved_flags: uint8;
    timezone: uint32;
    collation: uint32;
    } &byteorder=littleendian &let {
    major_version: uint8 = tds_version_bytes[3];
    minor_version: uint8 = tds_version_bytes[2];
    patch_version: uint8 = tds_version_bytes[1];
    build_version: uint8 = tds_version_bytes[0];
    };

type TDS_71_OFFSETS_AND_LENGTHS = record {
    host_name_offset: uint16;
    host_name_length: uint16;
    username_offset: uint16;
    username_length: uint16;
    password_offset: uint16;
    password_length: uint16;
    app_name_offset: uint16;
    app_name_length: uint16;
    server_name_offset: uint16;
    server_name_length: uint16;
    unused_offset: uint16;
    unused_length: uint16;
    library_name_offset: uint16;
    library_name_length: uint16;
    locale_offset: uint16;
    locale_length: uint16;
    database_name_offset: uint16;
    database_name_length: uint16;
    client_id: bytestring &length=6;
    sspi_offset: uint16;
    sspi_length: uint16;
    attached_db_file_offset: uint16;
    attached_db_file_length: uint16;
    } &byteorder=littleendian;

type TDS_71_LOGIN_DATA = record {
    oal: TDS_71_OFFSETS_AND_LENGTHS;
    # Bytes are in UTF-16 so double the lengths.
    host_name: bytestring &length=oal.host_name_length*2;
    username: bytestring &length=oal.username_length*2;
    password: bytestring &length=oal.password_length*2;
    app_name: bytestring &length=oal.app_name_length*2;
    server_name: bytestring &length=oal.server_name_length*2;
    unused: bytestring &length=oal.unused_length*2;
    library_name: bytestring &length=oal.library_name_length*2;
    locale: bytestring &length=oal.locale_length*2;
    database_name: bytestring &length=oal.database_name_length*2;
    sspi: bytestring &length=oal.sspi_length*2;
    attached_db_file: bytestring &length=oal.attached_db_file_length*2;
    } &byteorder=littleendian;

type TDS_LOGIN = record {
    login_header: TDS7_LOGIN_HEADER;
    field: case(login_header.major_version) of {
        TDS_71  -> data_71 : TDS_71_LOGIN_DATA;
        default -> unknown : bytestring &restofdata;
    };
    } &byteorder=littleendian;

type Stream_Header = record {
    total_len       : uint32;
    header_len      : uint32;
    header_type     : uint16;
    descriptor      : uint64;
    request_count   : uint32;
    } &byteorder=littleendian;

type TDS_RESPONSE = record {
    tokens  : bytestring &restofdata;
    } &byteorder=bigendian;
