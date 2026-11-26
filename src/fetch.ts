import * as http from './http';
import * as https from './https';
import {
  createFetch,
  FetchHeaders,
  FetchRequest,
  FetchResponse,
  type HttpClientLike,
  type CreateFetchDeps,
  type NitroHeadersInit,
  type NitroBodyInit,
  type NitroRequestInit,
  type UploadProgressEvent,
  type FetchInput,
} from './fetchCore';
import {
  FetchBlob,
  FetchFile,
  FetchFormData,
  encodeFormData,
  encodeFormDataStream,
  parseFormData,
  setUriFileResolver,
  getUriFileResolver,
  type RnFileDescriptor,
  type ResolvedUriFile,
  type UriFileResolver,
  type EncodedMultipartStream,
  type NitroBlobPart,
  type NitroBlobPropertyBag,
  type NitroFilePropertyBag,
  type NitroFormDataEntryValue,
} from './fetchFormData';

export const fetch = createFetch({ http, https });

export {
  createFetch,
  FetchHeaders,
  FetchRequest,
  FetchResponse,
  FetchFormData,
  FetchBlob,
  FetchFile,
  FetchHeaders as Headers,
  FetchRequest as Request,
  FetchResponse as Response,
  FetchFormData as FormData,
  FetchBlob as Blob,
  FetchFile as File,
  encodeFormData,
  encodeFormDataStream,
  parseFormData,
  setUriFileResolver,
  getUriFileResolver,
};

export type {
  HttpClientLike,
  CreateFetchDeps,
  NitroHeadersInit,
  NitroBodyInit,
  NitroRequestInit,
  UploadProgressEvent,
  FetchInput,
  RnFileDescriptor,
  ResolvedUriFile,
  UriFileResolver,
  EncodedMultipartStream,
  NitroBlobPart,
  NitroBlobPropertyBag,
  NitroFilePropertyBag,
  NitroFormDataEntryValue,
};
