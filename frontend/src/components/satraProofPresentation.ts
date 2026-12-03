const notRecorded = 'Not recorded';

export const proofValue = (value: unknown): string => {
  if (value === null || value === undefined || value === '') return notRecorded;
  return String(value);
};

export const proofMetadata = (proof: any) => ({
  baselineContainer: proofValue(proof?.container_ids?.baseline),
  candidateContainer: proofValue(proof?.container_ids?.candidate),
  imageDigest: proofValue(proof?.image_digest),
  baselineCommit: proofValue(proof?.commit_hashes?.baseline),
  candidateCommit: proofValue(proof?.commit_hashes?.candidate),
});
