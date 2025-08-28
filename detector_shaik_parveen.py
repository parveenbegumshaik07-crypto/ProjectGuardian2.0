import json
import re
import csv
import sys

def mask_phone(value):
    if len(value) == 10 and value.isdigit():
        return value[:2] + 'XXXXXX' + value[-2:]
    return value

def mask_aadhar(value):
    if len(value) == 12 and value.isdigit():
        return '********' + value[-4:]
    return value

def mask_passport(value):
    if len(value) == 8 and value[0].isalpha() and value[1:].isdigit():
        return value[0] + 'XXXX' + value[-3:]
    return value

def mask_upi(value):
    if '@' in value:
        parts = value.split('@')
        user = parts[0]
        domain = '@' + parts[1]
        if user.isdigit() and len(user) == 10:
            masked_user = mask_phone(user)
        else:
            masked_user = '.'.join(part[0] + 'X' * (len(part) - 1) if len(part) > 0 else part for part in user.split('.'))
        return masked_user + domain
    return value

def mask_name_or_part(value):
    words = value.split()
    masked = []
    for word in words:
        if len(word) > 1:
            masked.append(word[0] + 'X' * (len(word) - 1))
        else:
            masked.append(word)
    return ' '.join(masked)

def mask_email(value):
    if '@' in value:
        local, domain = value.split('@', 1)
        masked_local = '.'.join(part[0] + 'X' * (len(part) - 1) if len(part) > 0 else part for part in local.split('.'))
        return masked_local + '@' + domain
    return value

def mask_address(value):
    return '[REDACTED_ADDRESS]'

def mask_device(value):
    if len(value) > 3:
        return value[:3] + 'XXX'
    return '[REDACTED_DEVICE]'

def mask_ip(value):
    parts = value.split('.')
    if len(parts) == 4:
        return parts[0] + '.' + parts[1] + '.X.X'
    return '[REDACTED_IP]'

def process_record(data_json):
    try:
        json_dict = json.loads(data_json)
    except json.JSONDecodeError:
        return data_json, False

    # Detect standalone PII
    standalone_keys = []
    for key, val in json_dict.items():
        val_str = str(val)
        if key == 'phone' and re.match(r'^\d{10}$', val_str):
            standalone_keys.append(key)
        elif key == 'aadhar' and re.match(r'^\d{12}$', val_str):
            standalone_keys.append(key)
        elif key == 'passport' and re.match(r'^[A-Z]\d{7}$', val_str):
            standalone_keys.append(key)
        elif key == 'upi_id' and re.match(r'.+@.+', val_str):
            standalone_keys.append(key)

    # Detect combinatorial PII
    has_name = False
    name_related_keys = []
    if 'name' in json_dict:
        name_val = str(json_dict['name'])
        if len(name_val.split()) >= 2:
            has_name = True
        name_related_keys.append('name')
    if 'first_name' in json_dict:
        name_related_keys.append('first_name')
    if 'last_name' in json_dict:
        name_related_keys.append('last_name')
    if 'last_name_initial' in json_dict:
        name_related_keys.append('last_name_initial')
    if 'first_name' in json_dict and ('last_name' in json_dict or 'last_name_initial' in json_dict):
        has_name = True

    has_email = 'email' in json_dict and '@' in str(json_dict.get('email', ''))
    has_address = 'address' in json_dict
    has_device = 'device_id' in json_dict
    has_ip = 'ip_address' in json_dict and bool(re.match(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$', str(json_dict['ip_address'])))

    comb_count = sum([has_name, has_email, has_address, has_device, has_ip])

    is_pii = len(standalone_keys) > 0 or comb_count >= 2

    # Redact
    redacted_dict = json_dict.copy()

    # Redact standalone PII
    for key in standalone_keys:
        if key == 'phone':
            redacted_dict[key] = mask_phone(str(json_dict[key]))
        elif key == 'aadhar':
            redacted_dict[key] = mask_aadhar(str(json_dict[key]))
        elif key == 'passport':
            redacted_dict[key] = mask_passport(str(json_dict[key]))
        elif key == 'upi_id':
            redacted_dict[key] = mask_upi(str(json_dict[key]))

    # Redact combinatorial PII if condition met
    if comb_count >= 2:
        if has_name:
            for nkey in name_related_keys:
                redacted_dict[nkey] = mask_name_or_part(str(json_dict[nkey]))
        if has_email:
            redacted_dict['email'] = mask_email(str(json_dict['email']))
        if has_address:
            redacted_dict['address'] = mask_address(str(json_dict['address']))
        if has_device:
            redacted_dict['device_id'] = mask_device(str(json_dict['device_id']))
        if has_ip:
            redacted_dict['ip_address'] = mask_ip(str(json_dict['ip_address']))

    redacted_json = json.dumps(redacted_dict)

    return redacted_json, is_pii

if __name__ == '__main__':
    if len(sys.argv) != 2:
        print("Usage: python3 detector_shaik_parveen.py <input_csv>")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = 'redacted_output_shaik_parveen.csv'

    with open(input_file, 'r', newline='', encoding='utf-8') as infile:
        reader = csv.DictReader(infile)
        rows = list(reader)

    with open(output_file, 'w', newline='', encoding='utf-8') as outfile:
        writer = csv.writer(outfile)
        writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])
        for row in rows:
            record_id = row['record_id']
            data_json = row['data_json'].strip('"') if row['data_json'].startswith('"') else row['data_json']
            redacted_json, is_pii = process_record(data_json)
            writer.writerow([record_id, redacted_json, is_pii])