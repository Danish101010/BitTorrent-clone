// main.cpp
#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <openssl/sha.h>
#include "lib/nlohmann/json.hpp"
#include <list>
#include <curl/curl.h>
#include <arpa/inet.h>
#include <cstring>
#include <random>
#include <sys/socket.h>
#include <netinet/in.h>
#include <unistd.h>
#include <algorithm>
#include <chrono>
#include <thread>

using json = nlohmann::json;

size_t info_start = 0, info_end = 0;
bool found_info = false;

// --------------------- helpers (existing and fixed) ---------------------

std::list<std::string> split_pieces(const std::string& pieces) {
    std::list<std::string> result;
    for (size_t i = 0; i + 20 <= pieces.length(); i += 20) {
        std::string piece = pieces.substr(i, 20);
        std::stringstream ss;
        ss << std::hex << std::setfill('0') << std::nouppercase;
        for (unsigned char piece_char : piece) {
            ss << std::setw(2) << static_cast<int>(piece_char & 0xff);
        }
        result.push_back(ss.str());
    }
    return result;
}

json decode_bencoded_value(const std::string &encoded, size_t &i);

json decode_bencoded_value(const std::string &encoded, size_t &i) {
    if (i >= encoded.size()) throw std::runtime_error("Unexpected end of bencode");
    if (std::isdigit((unsigned char)encoded[i])) {
        size_t colon = encoded.find(':', i);
        if (colon == std::string::npos) throw std::runtime_error("Invalid string encoding");
        int64_t len = std::stoll(encoded.substr(i, colon - i));
        i = colon + 1;
        if (i + len > encoded.size()) throw std::runtime_error("String length out of range");
        std::string str = encoded.substr(i, len);
        i += len;
        return str;
    }
    else if (encoded[i] == 'i') {
        size_t end = encoded.find('e', i);
        if (end == std::string::npos) throw std::runtime_error("Invalid integer encoding");
        int64_t num = std::stoll(encoded.substr(i + 1, end - i - 1));
        i = end + 1;
        return num;
    }
    else if (encoded[i] == 'l') {
        i++;
        json arr = json::array();
        while (i < encoded.size() && encoded[i] != 'e') {
            arr.push_back(decode_bencoded_value(encoded, i));
        }
        if (i >= encoded.size()) throw std::runtime_error("Invalid list encoding");
        i++;
        return arr;
    }
    else if (encoded[i] == 'd') {
        i++;
        json obj = json::object();
        while (i < encoded.size() && encoded[i] != 'e') {
            json key = decode_bencoded_value(encoded, i);
            if (!key.is_string()) throw std::runtime_error("Dictionary key must be string");
            std::string keystr = key.get<std::string>();

            if (keystr == "info" && !found_info) {
                found_info = true;
                info_start = i;
                json value = decode_bencoded_value(encoded, i);
                info_end = i;
                obj["info"] = value;
            } else {
                json value = decode_bencoded_value(encoded, i);
                obj[keystr] = value;
            }
        }
        if (i >= encoded.size()) throw std::runtime_error("Invalid dict encoding");
        i++;
        return obj;
    }
    else {
        throw std::runtime_error("Invalid bencode at position " + std::to_string(i));
    }
}

json decode_bencoded_value(const std::string &encoded) {
    size_t i = 0;
    return decode_bencoded_value(encoded, i);
}

std::string sha1_raw(const std::string &input) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(input.data()), input.size(), hash);
    return std::string(reinterpret_cast<char*>(hash), SHA_DIGEST_LENGTH);
}

std::string sha1_hex(const std::string &input) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(input.data()), input.size(), hash);
    std::ostringstream oss;
    oss << std::hex << std::setfill('0') << std::nouppercase;
    for (int i = 0; i < SHA_DIGEST_LENGTH; ++i) {
        oss << std::setw(2) << (int)(hash[i] & 0xff);
    }
    return oss.str();
}

// URL encode raw bytes: percent-encode any byte that's not unreserved per RFC3986
std::string url_encode_raw(const std::string &raw) {
    std::ostringstream oss;
    oss << std::hex << std::uppercase;
    for (unsigned char c : raw) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~') {
            oss << c;
        } else {
            oss << '%' << std::setw(2) << int(c);
        }
    }
    return oss.str();
}

// rename callback to avoid name clash with curl typedef
size_t write_data_callback(void *contents, size_t size, size_t nmemb, void *userp) {
    size_t total_size = size * nmemb;
    std::string *str = (std::string*) userp;
    str->append((char*)contents, total_size);
    return total_size;
}

// --------------------- Torrent parsing & meta ---------------------

struct TorrentMeta {
    std::string tracker_url;
    int64_t length;
    std::string info_hash_raw; // raw 20 bytes
    std::string info_hash_hex; // printable hex
    int64_t piece_length;
    std::list<std::string> pieces_hex; // list of 40-char hex hashes
};

TorrentMeta parse_torrent_file(const std::string &file_name) {
    found_info = false;
    info_start = info_end = 0;

    std::ifstream file(file_name, std::ios::binary);
    if (!file) throw std::runtime_error("Error: Cannot open file " + file_name);
    std::string data((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());

    size_t pos = 0;
    json torrent_info = decode_bencoded_value(data, pos);

    if (!torrent_info.contains("announce")) throw std::runtime_error("Torrent missing announce");
    if (!torrent_info.contains("info")) throw std::runtime_error("Torrent missing info dictionary");

    std::string tracker_url = torrent_info["announce"].get<std::string>();

    int64_t length = 0;
    if (torrent_info["info"].contains("length")) {
        length = torrent_info["info"]["length"].get<int64_t>();
    } else if (torrent_info["info"].contains("files")) {
        for (auto &f : torrent_info["info"]["files"]) {
            length += f["length"].get<int64_t>();
        }
    } else {
        throw std::runtime_error("Could not determine total length");
    }

    if (info_end <= info_start || info_end > data.size()) {
        throw std::runtime_error("Failed to capture info dictionary raw bytes");
    }
    std::string info_bytes = data.substr(info_start, info_end - info_start);
    std::string info_hash_raw = sha1_raw(info_bytes);
    std::string info_hash_hex = sha1_hex(info_bytes);

    int64_t piece_length = 0;
    if (torrent_info["info"].contains("piece length")) {
        piece_length = torrent_info["info"]["piece length"].get<int64_t>();
    }

    std::list<std::string> pieces_hex;
    if (torrent_info["info"].contains("pieces")) {
        std::string pieces_raw = torrent_info["info"]["pieces"].get<std::string>();
        if (pieces_raw.size() % 20 != 0) throw std::runtime_error("Invalid pieces length in torrent file");
        pieces_hex = split_pieces(pieces_raw);
    }

    return {tracker_url, length, info_hash_raw, info_hash_hex, piece_length, pieces_hex};
}

// --------------------- Tracker: get peers list ---------------------

// returns vector of (ip, port)
std::vector<std::pair<std::string,int>> get_peers_list(const std::string &tracker_url, const std::string &info_hash_raw, int64_t left) {
    std::string peer_id = "-PC0001-123456789012"; // 20 chars example
    std::ostringstream url;
    url << tracker_url
        << "?info_hash=" << url_encode_raw(info_hash_raw)
        << "&peer_id=" << url_encode_raw(peer_id)
        << "&port=6881&uploaded=0&downloaded=0"
        << "&left=" << left
        << "&compact=1";

    CURL *curl = curl_easy_init();
    if (!curl) throw std::runtime_error("Failed to init curl");

    std::string response;
    curl_easy_setopt(curl, CURLOPT_URL, url.str().c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_data_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "CustomTorrentClient/1.0");
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);

    CURLcode res = curl_easy_perform(curl);
    curl_easy_cleanup(curl);
    if (res != CURLE_OK){
        std::cerr << "Warning: tracker request failed: "
              << curl_easy_strerror(res) << std::endl;
    // Continue if you have peer list from earlier or fallback peer
        return {};
    }

    size_t pos = 0;
    json tracker_resp = decode_bencoded_value(response, pos);

    std::vector<std::pair<std::string,int>> out;
    if (!tracker_resp.contains("peers")) return out;

    std::string peers_bin = tracker_resp["peers"].get<std::string>();
    for (size_t i = 0; i + 6 <= peers_bin.size(); i += 6) {
        unsigned char b0 = static_cast<unsigned char>(peers_bin[i]);
        unsigned char b1 = static_cast<unsigned char>(peers_bin[i+1]);
        unsigned char b2 = static_cast<unsigned char>(peers_bin[i+2]);
        unsigned char b3 = static_cast<unsigned char>(peers_bin[i+3]);
        uint16_t port_net;
        std::memcpy(&port_net, peers_bin.data() + i + 4, 2);
        uint16_t port = ntohs(port_net);
        std::ostringstream ip;
        ip << (int)b0 << "." << (int)b1 << "." << (int)b2 << "." << (int)b3;
        out.emplace_back(ip.str(), (int)port);
    }
    return out;
}

// --------------------- Socket helpers ---------------------

// read exactly n bytes into buffer (handles partial reads). Throws on error/EOF.
void read_n_bytes(int sock, void *buf, size_t n) {
    char *p = (char*)buf;
    size_t read_so_far = 0;
    while (read_so_far < n) {
        ssize_t r = recv(sock, p + read_so_far, n - read_so_far, 0);
        if (r <= 0) throw std::runtime_error("Socket read error or closed");
        read_so_far += (size_t)r;
    }
}

// write all bytes
void write_all(int sock, const void *buf, size_t n) {
    const char *p = (const char*)buf;
    size_t written = 0;
    while (written < n) {
        ssize_t w = send(sock, p + written, n - written, 0);
        if (w <= 0) throw std::runtime_error("Socket write error");
        written += (size_t)w;
    }
}

// --------------------- Peer messaging helpers ---------------------

std::string generate_peer_id() {
    std::string pid(20, '\0');
    std::random_device rd;
    for (int i = 0; i < 20; ++i) pid[i] = static_cast<char>(rd() & 0xFF);
    return pid;
}

std::string bytes_to_hex(const std::string &bytes) {
    std::ostringstream oss;
    oss << std::hex << std::setfill('0');
    for (unsigned char c : bytes) oss << std::setw(2) << (int)(c & 0xFF);
    return oss.str();
}

// send handshake, return peer_id received (20-byte raw)
std::string perform_handshake_and_get_peer_id(int sock, const std::string &info_hash_raw, const std::string &my_peer_id) {
    std::string pstr = "BitTorrent protocol";
    uint8_t pstrlen = (uint8_t)pstr.size();
    std::string reserved(8, '\0');

    std::string handshake;
    handshake.push_back((char)pstrlen);
    handshake += pstr;
    handshake += reserved;
    handshake += info_hash_raw; // 20 bytes
    handshake += my_peer_id;    // 20 bytes

    write_all(sock, handshake.data(), handshake.size());

    // recv handshake back
    uint8_t remote_pstrlen;
    read_n_bytes(sock, &remote_pstrlen, 1);
    if (remote_pstrlen != pstrlen) throw std::runtime_error("Unexpected pstrlen from peer");
    std::string remote_pstr(remote_pstrlen, '\0');
    read_n_bytes(sock, &remote_pstr[0], remote_pstrlen);
    char reserved_buf[8];
    read_n_bytes(sock, reserved_buf, 8);
    std::string remote_info_hash(20, '\0');
    read_n_bytes(sock, &remote_info_hash[0], 20);
    if (remote_info_hash != info_hash_raw) throw std::runtime_error("Info hash mismatch with peer");
    std::string remote_peer_id(20, '\0');
    read_n_bytes(sock, &remote_peer_id[0], 20);
    return remote_peer_id;
}

// read a peer message: returns pair<msg_id, payload_string>
// msg_id = -1 indicates keep-alive (length 0)
std::pair<int, std::string> read_peer_message(int sock) {
    uint32_t len_prefix_net;
    read_n_bytes(sock, &len_prefix_net, 4);
    uint32_t len_prefix = ntohl(len_prefix_net);
    if (len_prefix == 0) return {-1, std::string()}; // keep-alive
    uint8_t msg_id;
    read_n_bytes(sock, &msg_id, 1);
    size_t payload_len = len_prefix - 1;
    std::string payload(payload_len, '\0');
    if (payload_len > 0) read_n_bytes(sock, &payload[0], payload_len);
    return { (int)msg_id, payload };
}

// send interested (id=2)
void send_interested(int sock) {
    uint32_t len = htonl(1);
    uint8_t id = 2;
    write_all(sock, &len, 4);
    write_all(sock, &id, 1);
}

// send request for block: index, begin, length
void send_request_block(int sock, uint32_t index, uint32_t begin, uint32_t block_len) {
    uint32_t len_net = htonl(13);
    uint8_t id = 6;
    write_all(sock, &len_net, 4);
    write_all(sock, &id, 1);
    uint32_t tmp;

    tmp = htonl(index);
    write_all(sock, &tmp, 4);
    tmp = htonl(begin);
    write_all(sock, &tmp, 4);
    tmp = htonl(block_len);
    write_all(sock, &tmp, 4);
}

// send keep-alive? we don't need it, so omitted

// --------------------- Download single piece from a peer ---------------------

// Connects to given peer and downloads the requested piece index.
// Returns vector<char> with piece bytes.
std::vector<char> download_piece_from_peer(const TorrentMeta &meta, const std::string &peer_ip, int peer_port, int piece_index) {
    // connect socket
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) throw std::runtime_error("Socket creation failed");

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(peer_port);
    if (inet_pton(AF_INET, peer_ip.c_str(), &addr.sin_addr) <= 0) {
        close(sock);
        throw std::runtime_error("Invalid peer IP address");
    }
    if (connect(sock, (sockaddr*)&addr, sizeof(addr)) < 0) {
        close(sock);
        throw std::runtime_error("Failed to connect to peer");
    }

    // handshake
    std::string my_peer_id = generate_peer_id();
    perform_handshake_and_get_peer_id(sock, meta.info_hash_raw, my_peer_id);

    // wait for bitfield
    bool have_bitfield = false;
    // It's possible peer sends other messages; loop until bitfield or timeout
    while (!have_bitfield) {
        auto [mid, payload] = read_peer_message(sock);
        if (mid == -1) continue; // keep-alive
        if (mid == 5) { have_bitfield = true; break; }
        // if it's not bitfield, keep reading (some peers may not send bitfield)
        // but to be robust, break if unchoke arrives (we can continue)
        if (mid == 1) { // unchoke arrived early
            have_bitfield = true;
            break;
        }
    }

    // send interested
    send_interested(sock);

    // wait for unchoke
    bool unchoked = false;
    while (!unchoked) {
        auto [mid, payload] = read_peer_message(sock);
        if (mid == -1) continue;
        if (mid == 1) { unchoked = true; break; }
        // ignore other messages
    }

    // compute piece length (handle last piece)
    uint32_t piece_len = static_cast<uint32_t>(meta.piece_length);
    uint32_t total_pieces = (meta.length + meta.piece_length - 1) / meta.piece_length;
    if ((uint32_t)piece_index == total_pieces - 1) {
        uint64_t last_len = (uint64_t)meta.length - (uint64_t)piece_index * (uint64_t)meta.piece_length;
        piece_len = static_cast<uint32_t>(last_len);
    }

    const uint32_t BLOCK_SIZE = 16 * 1024;
    uint32_t num_blocks = (piece_len + BLOCK_SIZE - 1) / BLOCK_SIZE;
    std::vector<char> piece_data(piece_len);

    const uint32_t PIPELINE = 5;
    uint32_t next_block = 0;
    uint32_t pending_requests = 0;
    uint32_t blocks_received = 0;

    // initial pipeline
    while (next_block < num_blocks && pending_requests < PIPELINE) {
        uint32_t begin = next_block * BLOCK_SIZE;
        uint32_t this_block_len = std::min<uint32_t>(BLOCK_SIZE, piece_len - begin);
        send_request_block(sock, (uint32_t)piece_index, begin, this_block_len);
        ++next_block;
        ++pending_requests;
    }

    // receive until all blocks received
    while (blocks_received < num_blocks) {
        auto [mid, payload] = read_peer_message(sock);
        if (mid == -1) continue;
        if (mid == 7) {
            if (payload.size() < 8) { close(sock); throw std::runtime_error("Invalid piece payload"); }
            uint32_t idx_net; std::memcpy(&idx_net, payload.data(), 4);
            uint32_t idx = ntohl(idx_net);
            uint32_t begin_net; std::memcpy(&begin_net, payload.data() + 4, 4);
            uint32_t begin = ntohl(begin_net);
            size_t block_len = payload.size() - 8;
            if (idx != (uint32_t)piece_index) {
                // ignore other piece
                continue;
            }
            if (begin + block_len > piece_data.size()) { close(sock); throw std::runtime_error("Block out of range"); }
            std::memcpy(piece_data.data() + begin, payload.data() + 8, block_len);
            ++blocks_received;
            --pending_requests;

            if (next_block < num_blocks) {
                uint32_t begin2 = next_block * BLOCK_SIZE;
                uint32_t this_block_len2 = std::min<uint32_t>(BLOCK_SIZE, piece_len - begin2);
                send_request_block(sock, (uint32_t)piece_index, begin2, this_block_len2);
                ++next_block;
                ++pending_requests;
            }
        } else {
            // ignore other messages
            continue;
        }
    }

    close(sock);
    return piece_data;
}

// --------------------- Download entire file (all pieces) ---------------------

void download_entire_file(const std::string &torrent_file, const std::string &out_path) {
    TorrentMeta meta = parse_torrent_file(torrent_file);

    // get peers
    auto peers = get_peers_list(meta.tracker_url, meta.info_hash_raw, meta.length);
    if (peers.empty()) throw std::runtime_error("No peers available from tracker");
    // we'll use the first peer for simplicity (reconnect per piece)
    std::string peer_ip = peers[0].first;
    int peer_port = peers[0].second;

    // prepare final buffer
    std::vector<char> full_file((size_t)meta.length);

    // pieces vector for indexing
    std::vector<std::string> pieces_vec(meta.pieces_hex.begin(), meta.pieces_hex.end());
    size_t num_pieces = pieces_vec.size();

    for (size_t piece_index = 0; piece_index < num_pieces; ++piece_index) {
        // download piece (we reconnect for each piece; simpler and robust)
        std::vector<char> piece_data = download_piece_from_peer(meta, peer_ip, peer_port, (int)piece_index);

        // verify SHA1
        unsigned char sha1_hash[SHA_DIGEST_LENGTH];
        SHA1(reinterpret_cast<const unsigned char*>(piece_data.data()), piece_data.size(), sha1_hash);
        std::ostringstream oss;
        oss << std::hex << std::setfill('0') << std::nouppercase;
        for (int i = 0; i < SHA_DIGEST_LENGTH; ++i) oss << std::setw(2) << (int)(sha1_hash[i] & 0xff);
        std::string got_hash_hex = oss.str();

        std::string expected = pieces_vec[piece_index];
        if (got_hash_hex != expected) {
            throw std::runtime_error("Piece hash mismatch at index " + std::to_string(piece_index));
        }

        // copy into full_file buffer at correct offset
        size_t offset = piece_index * (size_t)meta.piece_length;
        if (offset + piece_data.size() > full_file.size()) throw std::runtime_error("Piece writing out of range");
        std::copy(piece_data.begin(), piece_data.end(), full_file.begin() + offset);
    }

    // write full file
    std::ofstream out(out_path, std::ios::binary);
    if (!out) throw std::runtime_error("Failed to open output path for writing");
    out.write(full_file.data(), full_file.size());
    out.close();
}

// --------------------- main & command parsing ---------------------

int main(int argc, char* argv[]) {
    std::cout << std::unitbuf;
    std::cerr << std::unitbuf;

    if (argc < 2) {
        std::cerr << "Usage: " << argv[0] << " <command> ...\n";
        return 1;
    }

    std::string command = argv[1];

    try {
        if (command == "download") {
            // download -o /tmp/test.txt sample.torrent
            if (argc < 5) {
                std::cerr << "Usage: " << argv[0] << " download -o <out_path> <torrent_file>\n";
                return 1;
            }
            if (std::string(argv[2]) != "-o") { std::cerr << "Expected -o <out_path>\n"; return 1; }
            std::string out_path = argv[3];
            std::string torrent_file = argv[4];
            download_entire_file(torrent_file, out_path);
            // success: print nothing (tests check file contents)
            return 0;
        }
        else if (command == "download_piece") {
            if (argc < 6) { std::cerr << "Usage: download_piece -o <out_path> <torrent_file> <piece_index>\n"; return 1; }
            if (std::string(argv[2]) != "-o") { std::cerr << "Expected -o <out_path>\n"; return 1; }
            std::string out_path = argv[3];
            std::string torrent_file = argv[4];
            int piece_index = std::stoi(argv[5]);
            std::vector<char> piece = download_piece_from_peer(parse_torrent_file(torrent_file), get_peers_list(parse_torrent_file(torrent_file).tracker_url, parse_torrent_file(torrent_file).info_hash_raw, parse_torrent_file(torrent_file).length)[0].first,
                                                              get_peers_list(parse_torrent_file(torrent_file).tracker_url, parse_torrent_file(torrent_file).info_hash_raw, parse_torrent_file(torrent_file).length)[0].second, piece_index);
            std::ofstream out(out_path, std::ios::binary);
            out.write(piece.data(), piece.size());
            out.close();
            return 0;
        }
        else if (command == "info") {
            if (argc < 3) { std::cerr << "Missing torrent file\n"; return 1; }
            TorrentMeta meta = parse_torrent_file(argv[2]);
            std::cout << "Tracker URL: " << meta.tracker_url << "\n";
            std::cout << "Length: " << meta.length << "\n";
            std::cout << "Info Hash: " << meta.info_hash_hex << "\n";
            std::cout << "Piece Length: " << meta.piece_length << "\n";
            std::cout << "Pieces: ";
            for (auto &p : meta.pieces_hex) std::cout << p << " ";
            std::cout << "\n";
            return 0;
        }
        else if (command == "peers") {
            if (argc < 3) { std::cerr << "Missing torrent file\n"; return 1; }
            TorrentMeta meta = parse_torrent_file(argv[2]);
            auto peers = get_peers_list(meta.tracker_url, meta.info_hash_raw, meta.length);
            for (auto &pp : peers) std::cout << pp.first << ":" << pp.second << "\n";
            return 0;
        }
        else if (command == "decode") {
            if (argc < 3) { std::cerr << "Missing value\n"; return 1; }
            std::string encoded_value = argv[2];
            json decoded_value = decode_bencoded_value(encoded_value);
            // ensure newline at end for strict tests
            std::cout << decoded_value.dump() << "\n";
            return 0;
        }
        else if (command == "handshake") {
            if (argc < 4) { std::cerr << "Usage handshake <torrent> <ip:port>\n"; return 1; }
            std::string torrent_file = argv[2];
            std::string peer_arg = argv[3];
            size_t colon_pos = peer_arg.find(':');
            if (colon_pos == std::string::npos) throw std::runtime_error("Invalid peer format");
            std::string peer_ip = peer_arg.substr(0, colon_pos);
            int peer_port = std::stoi(peer_arg.substr(colon_pos + 1));
            TorrentMeta meta = parse_torrent_file(torrent_file);
            int sock = socket(AF_INET, SOCK_STREAM, 0);
            if (sock < 0) throw std::runtime_error("Socket creation failed");
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(peer_port);
            if (inet_pton(AF_INET, peer_ip.c_str(), &addr.sin_addr) <= 0) { close(sock); throw std::runtime_error("Invalid IP"); }
            if (connect(sock, (sockaddr*)&addr, sizeof(addr)) < 0) { close(sock); throw std::runtime_error("Connect failed"); }
            std::string my_pid = generate_peer_id();
            std::string remote_pid = perform_handshake_and_get_peer_id(sock, meta.info_hash_raw, my_pid);
            std::cout << "Peer ID: " << bytes_to_hex(remote_pid) << "\n";
            close(sock);
            return 0;
        }
        else {
            std::cerr << "Unknown command: " << command << "\n";
            return 1;
        }
    } catch (const std::exception &ex) {
        std::cerr << "Error: " << ex.what() << std::endl;
        return 1;
    }
}
