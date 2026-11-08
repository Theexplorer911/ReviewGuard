"""Safe, bounded streaming parser for Google Play Data Safety CSV files."""

from __future__ import annotations

import csv
import io
from typing import Any
from reviewguard.evidence.errors import SchemaValidationError
from reviewguard.integrations.google_play.data_safety.csv_schema import (
    EXPECTED_CSV_COLUMNS,
    MAX_CSV_BYTES,
    MAX_CSV_ROWS,
)
from reviewguard.integrations.google_play.data_safety.models import (
    AnswerRequirement,
    DataSafetyAnswer,
)


class PlayDataSafetyCsvParser:
    """Safe parser for Google Play Console Data Safety export CSV."""

    def parse_bytes(self, raw_bytes: bytes) -> list[DataSafetyAnswer]:
        if len(raw_bytes) > MAX_CSV_BYTES:
            raise SchemaValidationError(f"CSV file size {len(raw_bytes)} exceeds maximum {MAX_CSV_BYTES} bytes")

        # Decode UTF-8 with BOM handling
        try:
            text = raw_bytes.decode("utf-8-sig")
        except UnicodeDecodeError as e:
            raise SchemaValidationError(f"Invalid UTF-8 encoding in CSV: {e}") from e

        reader = csv.reader(io.StringIO(text))
        try:
            header = next(reader)
        except StopIteration:
            raise SchemaValidationError("CSV file is completely empty") from None

        header_clean = [col.strip() for col in header]
        for expected in EXPECTED_CSV_COLUMNS:
            if expected not in header_clean:
                raise SchemaValidationError(f"CSV header missing required column: '{expected}'")

        col_map = {col: idx for idx, col in enumerate(header_clean)}

        answers: list[DataSafetyAnswer] = []
        row_num = 1  # 1 was header

        for row in reader:
            row_num += 1
            if row_num > MAX_CSV_ROWS:
                raise SchemaValidationError(f"CSV exceeds maximum row limit of {MAX_CSV_ROWS}")

            if not row or all(not cell.strip() for cell in row):
                continue  # skip blank lines

            q_id = row[col_map["Question ID"]].strip() if col_map["Question ID"] < len(row) else ""
            if not q_id:
                raise SchemaValidationError(f"Row {row_num}: Missing Question ID")

            resp_id = row[col_map["Response"]].strip() if col_map["Response"] < len(row) else None
            resp_id = resp_id or None

            resp_val_str = row[col_map["Response value"]].strip() if col_map["Response value"] < len(row) else ""
            if resp_val_str.upper() == "TRUE":
                resp_val = True
            elif resp_val_str.upper() == "FALSE":
                resp_val = False
            elif resp_val_str == "":
                resp_val = None
            else:
                raise SchemaValidationError(f"Row {row_num}: Invalid Response value '{resp_val_str}', expected TRUE, FALSE, or blank")

            req_str = row[col_map["Answer requirement"]].strip() if col_map["Answer requirement"] < len(row) else ""
            try:
                answer_req = AnswerRequirement(req_str)
            except ValueError:
                raise SchemaValidationError(f"Row {row_num}: Unknown Answer requirement '{req_str}'") from None

            q_label = row[col_map["Question label"]].strip() if col_map["Question label"] < len(row) else ""

            answers.append(
                DataSafetyAnswer(
                    question_id=q_id,
                    response_id=resp_id,
                    response_value=resp_val,
                    answer_requirement=answer_req,
                    question_label=q_label,
                    source_row_number=row_num,
                )
            )

        if not answers:
            raise SchemaValidationError("CSV contains no valid data rows")

        return answers
