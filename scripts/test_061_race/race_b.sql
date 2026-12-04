begin; select set_config('request.jwt.claim.sub','e0000000-0000-0000-0000-000000000005',true); select set_config('request.jwt.claims','',true); set local role authenticated;
select api.inspection_sync($j$[{"clientOpId": "e5000000-0000-0000-0000-000000000002", "op": "answers", "tenantId": "e1000000-0000-0000-0000-00000000000a", "inspectionId": "e4000000-0000-0000-0000-000000000001", "expectedRevision": 1, "answers": [{"questionId": "q3", "value": 4}]}]$j$::jsonb)->'results'->0->>'reason' as b_reason;
commit;
