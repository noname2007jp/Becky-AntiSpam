
    sqlite3* evaluation_db = nullptr;
    assert(sqlite3_open_v2(db_path.c_str(), &evaluation_db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK);
    sqlite3_stmt* evaluation_check = nullptr;
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT count(*), sum(CASE WHEN label=1 THEN 1 ELSE 0 END), "
        "sum(CASE WHEN label=0 THEN 1 ELSE 0 END) FROM evaluation_labels",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    // The legacy fixture inserts a row into evaluation_results only, not evaluation_labels.
    assert(sqlite3_column_int(evaluation_check, 0) == 3);
    assert(sqlite3_column_int(evaluation_check, 1) == 1);
    assert(sqlite3_column_int(evaluation_check, 2) == 2);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT count(*), sum(CASE WHEN actual_label=1 THEN 1 ELSE 0 END), "
        "sum(CASE WHEN actual_label=0 THEN 1 ELSE 0 END) FROM evaluation_results",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    assert(sqlite3_column_int(evaluation_check, 0) == 3);
    assert(sqlite3_column_int(evaluation_check, 1) == 1);
    assert(sqlite3_column_int(evaluation_check, 2) == 2);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT predicted_verdict,actual_label FROM evaluation_results WHERE message_hash=?1",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    sqlite3_bind_text(evaluation_check, 1, std::string(64, 'c').c_str(), -1, SQLITE_TRANSIENT);
    assert(sqlite3_step(evaluation_check) == SQLITE_ROW);
    assert(sqlite3_column_int(evaluation_check, 0) == 0);
    assert(sqlite3_column_int(evaluation_check, 1) == 0);
    sqlite3_finalize(evaluation_check);
    assert(sqlite3_prepare_v2(evaluation_db,
        "SELECT bayes_corr_probability,bayes_corr_evidence,bayes_corr_features "
        "FROM evaluation_results WHERE message_hash=?1",
        -1, &evaluation_check, nullptr) == SQLITE_OK);
    sqlite3_bind_text(evaluation_check, 1, std::string(64, 'c').c_str(), -1, SQLITE_TRANSIENT);