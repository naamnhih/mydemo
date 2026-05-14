import json
import csv
import os

INPUT_FOLDER = "InputFolder"
OUTPUT_FILE = "combined_output.csv"

records = []

# Process all files in folder
for filename in os.listdir(INPUT_FOLDER):

    # Only process txt or json files
    if filename.endswith(".txt") or filename.endswith(".json"):

        filepath = os.path.join(INPUT_FOLDER, filename)

        print(f"Processing: {filename}")

        with open(filepath, "r", encoding="utf-8") as file:
            content = file.read()

        # Fix malformed JSON issues
        content = content.replace("::", ":")
        content = content.replace("nullm", "null")

        json_objects = []

        brace_count = 0
        current_obj = ""

        # Extract complete JSON objects
        for char in content:

            if char == "{":
                brace_count += 1

            if brace_count > 0:
                current_obj += char

            if char == "}":
                brace_count -= 1

                # Completed one JSON object
                if brace_count == 0:
                    json_objects.append(current_obj)
                    current_obj = ""

        # Parse JSON objects
        for obj in json_objects:

            try:
                data = json.loads(obj)

                record = {
                    "Source_File": filename,
                    "Severity": data.get("severity", ""),
                    "Namespace": data.get("Namespace", ""),
                    "Link": data.get("Link", ""),
                    "FixedBy": data.get("FixedBy", ""),
                    "Description": data.get("Description", ""),
                    "CVE_Name": data.get("Name", ""),
                    "UpdatedBy": data.get("Metadata", {}).get("updatedBy", ""),
                    "RepoName": data.get("Metadata", {}).get("RepoName", ""),
                    "DistrosName": data.get("Metadata", {}).get("DistrosName", ""),
                    "NVD_Vector": data.get("Metadata", {}).get("NVD", {}).get("Vectors", ""),
                    "NVD_Score": data.get("Metadata", {}).get("NVD", {}).get("Score", "")
                }

                records.append(record)

            except Exception as e:
                print(f"Error in file {filename}: {e}")

# CSV headers
headers = [
    "Source_File",
    "Severity",
    "Namespace",
    "Link",
    "FixedBy",
    "Description",
    "CVE_Name",
    "UpdatedBy",
    "RepoName",
    "DistrosName",
    "NVD_Vector",
    "NVD_Score"
]

# Write combined CSV
with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as csvfile:

    writer = csv.DictWriter(csvfile, fieldnames=headers)

    writer.writeheader()
    writer.writerows(records)

print(f"\nCombined CSV generated successfully: {OUTPUT_FILE}")