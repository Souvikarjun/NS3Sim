import csv

for i in range(1, 11):
    filename = f'FixedResults.csv'
    with open(filename, mode='r', newline='') as file:
        reader = csv.reader(file)
        res = [row for row in reader if row]

FIELDS = ['algorithm_name', 'encryption_time', 'decryption_time', 'total_time', 'key_generation_time', 'key_generation_byte']


algorithms = {}
for row in res:
    if row[0] != 'algorithm':
        algorithm_name = row[0]
        if algorithm_name not in algorithms:
            algorithms[algorithm_name] = {
                'count': 0,
                'encryption_time': float(0),
                'decryption_time': float(0),
                'total_time': float(0),
                'key_generation_time': float(0),
                'key_generation_byte': float(0)
            }
        if algorithm_name in algorithms:
            algorithms[algorithm_name] = {
                'count': algorithms[algorithm_name]['count'] + 1,
                'encryption_time': algorithms[algorithm_name]['encryption_time'] + float(row[7]),
                'decryption_time': algorithms[algorithm_name]['decryption_time'] + float(row[8]),
                'total_time': algorithms[algorithm_name]['total_time'] + float(row[7])+float(row[8])+float(row[11]),
                'key_generation_time': algorithms[algorithm_name]['key_generation_time'] + float(row[11]),
                'key_generation_byte': algorithms[algorithm_name]['key_generation_byte'] + float(row[12])
            }


with open("AVRGResults.csv", "w", newline="", encoding="utf-8") as file:
    writer = csv.writer(file)
    writer.writerow(FIELDS)

    for algorithm, values in algorithms.items():
        count = values["count"]
        writer.writerow([
            algorithm,
            values["encryption_time"] / count,
            values["decryption_time"] / count,
            values["total_time"] / count,
            values["key_generation_time"] / count,
            values["key_generation_byte"] / count,
        ])



# 7,8,11,12