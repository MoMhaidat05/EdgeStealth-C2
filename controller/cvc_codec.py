import random

# 19×6×15 = 1710 values per syllable (~10 bits)
C_START = ['b', 'c', 'd', 'f', 'g', 'h', 'j', 'k', 'l', 'm', 'n', 'p', 'r', 's', 't', 'v', 'w', 'x', 'z']
VOWELS = ['a', 'e', 'i', 'o', 'u', 'y']
C_END = ['b', 'c', 'd', 'f', 'g', 'k', 'l', 'm', 'n', 'p', 'r', 's', 't', 'x', 'z']

# chosen because none of these are valid CVC triplets
INFRA_KEYWORDS = ['api', 'cdn', 'assets', 'static', 'images', 'auth', 'www']
SAFE_TLDS = ['io', 'co', 'uk', 'us', 'eu', 'dev', 'app', 'org']

# decoder skips these so they don't corrupt data
IGNORE_WORDS = {
    'org', 'io', 'eu', 'us', 'uk', 'co', 'dev', 'app',
    'api', 'cdn', 'assets', 'static', 'images', 'auth', 'www',
}

def _value_to_syllable(value_10bit):
    idx_end = value_10bit % 15
    rem = value_10bit // 15
    idx_vow = rem % 6
    rem = rem // 6
    idx_start = rem % 19
    return f"{C_START[idx_start]}{VOWELS[idx_vow]}{C_END[idx_end]}"

def encode_bytes_to_domain(raw_data: bytes) -> str:
    if not raw_data: return ""
    
    # random prefix varies first syllable; length byte at end so decoder knows where data stops
    prefix = random.randint(1, 255)
    data_with_length = bytes([prefix]) + raw_data + bytes([len(raw_data)])
    
    huge_int = int.from_bytes(data_with_length, 'big')
    total_bits = len(data_with_length) * 8
    num_chunks = (total_bits + 9) // 10
    
    # fill MSB padding with random bits so the leading syllable isn't predictable
    padding_bits = num_chunks * 10 - total_bits
    if padding_bits > 0:
        random_pad = random.randint(1 << (padding_bits - 1), (1 << padding_bits) - 1)
        huge_int |= (random_pad << total_bits)
    
    cvc_list = []
    for _ in range(num_chunks):
        chunk_val = huge_int & 0x3FF 
        cvc_list.append(_value_to_syllable(chunk_val))
        huge_int >>= 10
        
    cvc_list.reverse()
    
    # 4 CVCs per label max (12 chars), 3 data labels max (keeps total under 5 labels)
    MAX_CVC_PER_LABEL = 4
    MAX_DATA_LABELS = 3
    
    n = len(cvc_list)
    data_labels = []
    idx = 0
    labels_left = MAX_DATA_LABELS
    
    while idx < n and labels_left > 0:
        remaining_cvcs = n - idx
        if labels_left == 1:
            take = min(remaining_cvcs, MAX_CVC_PER_LABEL)
        else:
            min_take = max(1, remaining_cvcs - (labels_left - 1) * MAX_CVC_PER_LABEL)
            max_take = min(MAX_CVC_PER_LABEL, remaining_cvcs)
            take = random.randint(min_take, max_take)
        
        label = "".join(cvc_list[idx:idx + take])
        data_labels.append(label)
        idx += take
        labels_left -= 1
    
    keyword = random.choice(INFRA_KEYWORDS)
    tld = random.choice(SAFE_TLDS)
    parts = [keyword] + data_labels + [tld]
    domain_name = ".".join(parts)

    return domain_name

encode_packet_to_domain = encode_bytes_to_domain

def _is_valid_cvc(s: str) -> bool:
    if len(s) != 3:
        return False
    return s[0] in C_START and s[1] in VOWELS and s[2] in C_END


def decode_domain_to_bytes(domain_string: str) -> bytes:
    """Inverse of encode — extracts data bytes from a CVC-encoded domain."""
    clean_parts = domain_string.lower().split('.')

    syllables = []

    for part in clean_parts:
        if part in IGNORE_WORDS:
            continue

        if len(part) == 0 or len(part) % 3 != 0:
            continue

        all_valid = True
        part_syllables = []
        for i in range(0, len(part), 3):
            sub = part[i:i+3]
            if _is_valid_cvc(sub) and sub not in IGNORE_WORDS:
                part_syllables.append(sub)
            else:
                all_valid = False
                break

        if all_valid and part_syllables:
            syllables.extend(part_syllables)

    if not syllables:
        return b""

    huge_int = 0

    for syl in syllables:
        try:
            idx_start = C_START.index(syl[0])
            idx_vow = VOWELS.index(syl[1])
            idx_end = C_END.index(syl[2])
            val_10bit = (idx_start * 90) + (idx_vow * 15) + idx_end
            huge_int = (huge_int << 10) | val_10bit
        except ValueError:
            continue

    if huge_int == 0:
        return b""

    total_bits_encoded = len(syllables) * 10
    byte_length = (total_bits_encoded + 7) // 8
    decoded_with_length = huge_int.to_bytes(byte_length, 'big')

    if len(decoded_with_length) < 2:
        return b""

    original_length = decoded_with_length[-1]
    if original_length == 0 or len(decoded_with_length) < original_length + 2:
        return b""
    original_data = decoded_with_length[-(original_length + 1):-1]

    return original_data