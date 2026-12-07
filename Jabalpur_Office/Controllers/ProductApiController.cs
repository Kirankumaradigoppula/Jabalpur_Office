using System.Data;
using Jabalpur_Office.Data;
using Jabalpur_Office.Filters;
using Jabalpur_Office.Helpers;
using Jabalpur_Office.Models;
using Jabalpur_Office.ServiceCore;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Cors;
using Microsoft.AspNetCore.Mvc;
using static Jabalpur_Office.Helpers.ApiHelper;
using static Jabalpur_Office.Filters.JwtTokenHelper;
using static Microsoft.EntityFrameworkCore.DbLoggerCategory;
using Microsoft.Data.SqlClient;
using System.Text;
using System.Net.NetworkInformation;
using static System.Net.Mime.MediaTypeNames;
using System.Collections.Generic;
using Newtonsoft.Json;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using System.Reflection.Emit;
using Microsoft.IdentityModel.Tokens;
using System.IO;
using System.Linq;
using iTextSharp.text;
using iTextSharp.text.pdf;
using System.Drawing;
using System.Net.Http;
using Newtonsoft.Json.Linq;
using static System.Net.WebRequestMethods;
using Org.BouncyCastle.Ocsp;
using Microsoft.AspNetCore.Rewrite;
using Org.BouncyCastle.Asn1.Cmp;
using UAParser;
using UAParser.Objects;
using System.Security.Cryptography;
using SkiaSharp;





namespace Jabalpur_Office.Controllers
{
    //[Authorize]
    [EnableCors("AllowAll")] // ✅ Use named policy defined in Program.cs
    [Route("api/ProductApiController")]

    //[ApiController]
    public class ProductApiController : BaseApiController
    {
        private readonly AppDbContext _context;
        private readonly IsssCore _core;

        private readonly JwtTokenHelper _jwtTokenHelper;

        private readonly IWebHostEnvironment _env;

        private readonly StorageSettings _settings;
        private readonly IHttpContextAccessor _httpContextAccessor;
        public ProductApiController(AppDbContext context, IsssCore core, JwtTokenHelper jwtToken, IWebHostEnvironment env, IOptions<StorageSettings> settings, IHttpContextAccessor httpContextAccessor) : base(context, core, jwtToken, settings, httpContextAccessor)
        {
            _context = context;
            _core = core;
            _jwtTokenHelper = jwtToken;
            _env = env;
            _settings = settings.Value;
            _httpContextAccessor = httpContextAccessor;
        }

        [AllowAnonymous]
        [HttpPost("DomainWiseClientDetails")] // Cleaner route syntax
        public IActionResult DomainWiseClientDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                // 1. Prepare wrapper & raw data
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                // 2. Convert to object dictionary
                var data = ApiHelper.ToObjectDictionary(rawData);
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // 3. Build SQL parameters
                var (paramList, pStatus, pMsg, _, _) =
                    SqlParamBuilderWithAdvanced.BuildAdvanced(
                        data: data,
                        keys: filterKeys,
                        includeTotalCount: false,
                        includeWhere: false
                    );
                // 4. Execute stored procedure
                DataTable dt = _core.ExecProcDt("ReactDomainWiseClientDetails", paramList.ToArray());

                // 5. Convert to output wrapper
                ApiHelper.SetDataTableListOutput(dt, outObj);

                // 6. Set output message + status
                SetOutput(pStatus, pMsg, outObj);

                return outObj;

            }, nameof(DomainWiseClientDetails), out _, skipTokenCheck: true));
        }

        //1.
        [AllowAnonymous]
        [HttpPost("validateUserLoginSeat")] // Cleaner route syntax
        public IActionResult ValidateUserLoginSeat([FromBody] LoginSeatRequest input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                // Step 1: Prepare output wrapper and extract dictionary
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input);
                var data = ApiHelper.ToObjectDictionary(rawData); // Converts to Dictionary<string, object>

                // Get only business filter keys -Exclude pSearch, pageIndex, pageSize
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters using helper
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    includeTotalCount: false,
                    includeWhere: false
                );

                // Step 3: Execute stored procedure
                DataTable dt = _core.ExecProcDt("GetReactValidateUserLoginSeat", paramList.ToArray());

                // Step 4: Populate output object
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                //outObj.Message = $"DEBUG: ROWCOUNT={dt?.Rows.Count ?? -1}, MSG={pMsg.Value}, STATUS={pStatus.Value}";
                return outObj;

            }, nameof(ValidateUserLoginSeat), out _, skipTokenCheck: true));
        }

        //2.
        [AllowAnonymous]
        [HttpPost]
        [Route("validateUser")] //2.
        public IActionResult validateUser([FromBody] ValidateUserRequest input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input);

                // Safe Dictionary<string, object>
                var data = ApiHelper.ToObjectDictionary(rawData);

                // Dynamic keys (safe even if input is null or empty)
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Use your new unified parameter builder
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    includeTotalCount: false,
                    includeWhere: false
                );
                DataTable dt = _core.ExecProcDt("ReactValidateUser", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);

                SetOutput(pStatus, pMsg, outObj);

                if (dt.Rows.Count > 0)
                {
                    var userId = Convert.ToString(dt.Rows[0]["USERID"]) ?? "";
                    var userName = Convert.ToString(dt.Rows[0]["FIRSTNAME"]) ?? "";
                    var mpSeatId = Convert.ToString(dt.Rows[0]["MP_SEAT_ID"]) ?? "";
                    // JWT token (optional)
                    string jwtToken = _jwtTokenHelper.GenerateToken(userId, userName, mpSeatId);

                    foreach (var item in outObj.DataList)
                    {
                        item["LOGIN_JWT_TOKEN"] = jwtToken;
                    }
                    if (!string.IsNullOrEmpty(jwtToken) &&
                        string.Equals(dt.Rows[0]["OTP_SMS_STATUS"]?.ToString(), "Y", StringComparison.OrdinalIgnoreCase))
                    {

                        var smsObject = new Dictionary<string, object>
                        {
                            ["TEMPLATE_NAME"] = "OTP_SMS_API",
                            ["MOBNO_LIST"] = Convert.ToString(dt.Rows[0]["MOBILENO"]) ?? string.Empty,
                            ["USERID"] = Convert.ToString(dt.Rows[0]["USERID"]) ?? string.Empty,
                            ["MP_SEAT_ID"] = Convert.ToString(dt.Rows[0]["MP_SEAT_ID"]) ?? string.Empty
                        };

                        //var smsResult = await SendSMSService(smsObject);

                        WrapperListData smsResult =
                             Task.Run(() => SendSMSService(smsObject))
                                 .GetAwaiter()
                                 .GetResult();

                        if (smsResult?.ExtraData != null &&
                          smsResult.ExtraData.TryGetValue("SMS_SERVICE_DETAILS", out var smsDetails))
                        {
                            // Option 1: Pass-through to parent response
                            outObj.ExtraData["SMS_SERVICE_DETAILS"] = smsDetails;
                            outObj.ExtraData["SMS_MESSAGE"] = smsResult?.Message ?? string.Empty; ;

                        }

                    }
                }

                return outObj;


            }, nameof(validateUser), out _, skipTokenCheck: true));
        }

        //[HttpPost]
        //[Route("GetOTP")] //3.
        //public async Task<IActionResult> GetOTP([FromBody] OtpRequest input)
        //{
        //    return await ExecuteWithHandlingAsync(async () =>
        //    {
        //        var (outObj, data) = PrepareWrapperAndData<WrapperObjectData>(input);

        //        // Get parameters
        //        var values = ApiHelper.ToObjectDictionary(data);
        //        string pROLE = values.ContainsKey("ROLE") ? values["ROLE"]?.ToString() ?? "" : "";
        //        string pMOBNO = values.ContainsKey("MOBNO") ? values["MOBNO"]?.ToString() ?? "" : "";

        //        // Get OTP_SMS_STATUS from DB
        //        string pQry = "SELECT DISTINCT OTP_SMS_STATUS FROM MP_SEATS WHERE MP_SEAT_ID = @MP_SEAT_ID";

        //        string smsOtpStatus = Convert.ToString(
        //            await _core.ExecScalarAsync(
        //                pQry,
        //                 new[] { new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID) }
        //            )
        //         );

        //        Dictionary<string, string> resultData = new();

        //        if (!string.IsNullOrEmpty(pROLE) && (pROLE.Contains("GUEST") || pROLE.Contains("ADMIN")))
        //        {
        //            if (smsOtpStatus == "Y")
        //            {
        //                string generatedOtp = new Random().Next(0, 999999).ToString("D6");

        //                if (!string.IsNullOrEmpty(generatedOtp) && !string.IsNullOrEmpty(pMOBNO))
        //                {
        //                    string sendResult = await SendOTPAsync(pMOBNO, pJWT_LOGIN_NAME, generatedOtp, "SEND", pROLE, pJWT_MP_SEAT_ID);
        //                    try
        //                    {
        //                        var pMessage = new SqlParameter("@pMessage", SqlDbType.VarChar, 500)
        //                        {
        //                            Direction = ParameterDirection.Output
        //                        };
        //                        var pStatusCode = new SqlParameter("@pStatusCode", SqlDbType.Int)
        //                        {
        //                            Direction = ParameterDirection.Output
        //                        };

        //                        List<SqlParameter> paramList = new()
        //                         {
        //                             new SqlParameter("@pROLE", pROLE),
        //                             new SqlParameter("@pMOBNO", pMOBNO),
        //                             new SqlParameter("@pLoginOTP", generatedOtp),
        //                             new SqlParameter("@pMP_SEAT_ID", pJWT_MP_SEAT_ID),
        //                             pMessage,
        //                             pStatusCode
        //                         };
        //                        await _core.ExecQryAsync("ReactUpdateOTP", paramList.ToArray());

        //                        resultData["OTP"] = generatedOtp;
        //                        resultData["Status"] = pStatusCode.Value?.ToString() == "200" ? "SUCCESS" : "FAILED";
        //                        resultData["Message"] = pMessage.Value?.ToString() ?? "OTP processed.";
        //                        resultData["StatusCode"] = pStatusCode.Value?.ToString() ?? "200";
        //                    }
        //                    catch (Exception Ex)
        //                    {
        //                        resultData["Status"] = "FAILED";
        //                        resultData["Message"] = $"Error saving OTP: {Ex.Message}";
        //                        resultData["StatusCode"] = "500";
        //                    }

        //                }
        //                else
        //                {
        //                    resultData["Status"] = "FAILED";
        //                    resultData["Message"] = "Missing mobile number or OTP generation failed.";
        //                    resultData["StatusCode"] = "422";
        //                }
        //            }
        //            else
        //            {
        //                resultData["Status"] = "FAILED";
        //                resultData["Message"] = "OTP sending not enabled.";
        //                resultData["StatusCode"] = "403";
        //            }
        //        }
        //        else
        //        {
        //            resultData["Status"] = "FAILED";
        //            resultData["Message"] = "Access denied: Invalid login role.";
        //            resultData["StatusCode"] = "403";
        //        }

        //        // Set Output
        //        outObj.DataObject = resultData;
        //        outObj.StatusCode = int.Parse(resultData["StatusCode"]);
        //        outObj.Message = resultData["Message"];

        //        return outObj.StatusCode switch
        //        {
        //            200 => Ok(outObj),
        //            403 => Forbid(),
        //            422 => UnprocessableEntity(outObj),
        //            _ => BadRequest(outObj)
        //        };

        //    }, "GetOTP", skipTokenCheck: false);
        //}


        //[HttpPost]
        //[Route("SendOTPAsync")]//4.
        //public async Task<string> SendOTPAsync(string pMobileNo, string pUserName, string pOTP, string pMode, string pLoginAs, string pMpSeatId)
        //{
        //    int sentMsgs = 0;
        //    int notSentMsgs = 0;
        //    var logOutput = new StringBuilder();

        //    try
        //    {
        //        string query = "SELECT DISTINCT OTP_SMS_API FROM MP_SEATS WHERE MP_SEAT_ID = @MP_SEAT_ID";
        //        string? smsApiUrl = Convert.ToString(await _core.ExecScalarAsync(query,
        //            new[] { new SqlParameter("@MP_SEAT_ID", pMpSeatId) }));

        //        if (!string.IsNullOrEmpty(smsApiUrl))
        //        {
        //            string finalUrl = smsApiUrl
        //                .Replace("{0}", Uri.EscapeDataString(pMobileNo))
        //                .Replace("{1}", Uri.EscapeDataString(pOTP))
        //                .Replace("{3}", Uri.EscapeDataString(pLoginAs));

        //            if (pMode == "SEND")
        //            {
        //                try
        //                {
        //                    using var httpClient = new HttpClient();
        //                    string response = await httpClient.GetStringAsync(finalUrl);

        //                    sentMsgs++;
        //                    logOutput.AppendLine($"[SUCCESS] {finalUrl}");
        //                    logOutput.AppendLine($"Response: {response}");
        //                }
        //                catch (HttpRequestException httpEx)
        //                {
        //                    notSentMsgs++;
        //                    logOutput.AppendLine($"[FAIL] {finalUrl}");
        //                    logOutput.AppendLine($"Error: {httpEx.Message}");
        //                    LogError(httpEx, "SendOTPAsync - HTTP request error");
        //                }
        //            }
        //        }
        //        else
        //        {
        //            notSentMsgs++;
        //            logOutput.AppendLine("No SMS API URL found for the given MP Seat ID.");
        //        }
        //    }
        //    catch (Exception ex)
        //    {
        //        logOutput.AppendLine($"[ERROR] Unexpected exception: {ex.Message}");
        //        LogError(ex, "SendOTPAsync - General Exception");
        //    }

        //    return $"Sent: {sentMsgs}, Failed: {notSentMsgs}\n{logOutput}";
        //}

        //5.
        [AllowAnonymous]
        [HttpPost("VerifyOTP")]
        public IActionResult VerifyOTP([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                // Step 1: Prepare output wrapper and input dictionary
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                     userId: pJWT_USERID,
                    includeTotalCount: false,
                    includeWhere: false
                );

                // Step 3: Execute stored procedure
                DataTable dt = _core.ExecProcDt("ReactVerifyOTP", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                if (outObj.StatusCode == 200)
                {
                    var context = _httpContextAccessor.HttpContext;

                    // JWT Token
                    string? token = context?.Request.Headers["Authorization"]
                      .FirstOrDefault()?.Replace("Bearer ", "").Trim();

                    // Browser / UA
                    string? browserInfo = context?.Request.Headers["User-Agent"].ToString();

                    // IP Address
                    string? forwardedHeader = context?.Request?.Headers["X-Forwarded-For"].FirstOrDefault();
                    string? ipAddress = !string.IsNullOrEmpty(forwardedHeader)
                        ? forwardedHeader //.Split(',')[0].Trim() // take first IP
                        : context?.Connection?.RemoteIpAddress?.ToString();

                    // UAParser
                    var parser = Parser.GetDefault();
                    ClientInfo clientInfo = parser.Parse(browserInfo);

                    // Browser
                    string browserName = clientInfo.Browser.Family;
                    string browserVersion = $"{clientInfo.Browser.Major}.{clientInfo.Browser.Minor}";

                    // OS
                    string deviceOS = clientInfo.OS.Family == "Windows" && clientInfo.OS.Major == "10"
                    ? "Windows 10 / 11"
                    : $"{clientInfo.OS.Family} {clientInfo.OS.Major}";

                    // Device Type
                    string deviceType;
                    string userAgent = browserInfo ?? string.Empty;
                    if (clientInfo.Device.IsSpider)
                    {
                        deviceType = "Bot";
                    }
                    else if (userAgent.ToLower().Contains("mobile"))
                    {
                        deviceType = "Mobile";
                    }
                    else if (userAgent.ToLower().Contains("tablet"))
                    {
                        deviceType = "Tablet";
                    }
                    else
                    {
                        deviceType = "Desktop";
                    }

                    string rawDeviceData = $"{ipAddress} - {userAgent} - {browserName} - {deviceOS}";

                    string deviceId;
                    using (SHA256 sha = SHA256.Create())
                    {
                        byte[] hash = sha.ComputeHash(Encoding.UTF8.GetBytes(rawDeviceData));
                        deviceId = Convert.ToBase64String(hash);
                    }


                    data["FLAG"] = "LOGIN";
                    data["TOKEN"] = token ?? string.Empty;
                    data["IP_ADDRESS"] = ipAddress ?? string.Empty;
                    data["BROWSER_INFO"] = browserInfo ?? string.Empty;
                    data["DEVICE_ID"] = deviceId;
                    data["DEVICE_TYPE"] = deviceType;
                    data["BROWSER_NAME"] = browserName;
                    data["BROWSER_VERSION"] = browserVersion;
                    data["DEVICE_OS"] = deviceOS;
                    data["RAW_DEVICE_DATA"] = rawDeviceData;
                    data["LOGIN_STATUS"] = "SUCCESS";
                    data["ENTRY_FROM"] = "PORTAL";
                    string updatedInput = JsonConvert.SerializeObject(data);

                    var LoginHistoryResult = CrudPortalLoginHistory(updatedInput) as ObjectResult;

                    // Merge status/message if needed
                    if (LoginHistoryResult?.Value is WrapperCrudObjectData imgOut)
                    {
                        string VisdbMsg = outObj.Message ?? string.Empty;
                        string fileMsg = (imgOut.Message != null && imgOut.Message.Any())
                         ? string.Join(" | ", imgOut.Message)
                         : string.Empty;


                        outObj.Message = string.IsNullOrWhiteSpace(VisdbMsg) ? fileMsg : $"{VisdbMsg} | {fileMsg}";

                    }

                }


             return outObj;

            }, nameof(VerifyOTP), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudPortalLoginHistory")] //4.
        public IActionResult CrudPortalLoginHistory([FromForm] string input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                // Step 1: Sanitize input JSON
                if (!string.IsNullOrEmpty(input))
                {
                    var jObj = Newtonsoft.Json.Linq.JObject.Parse(input);
                    jObj.Remove("MOBNO");
                    jObj.Remove("LOGIN_OTP");
                    input = jObj.ToString();
                }

                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                 string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

               );

                var allowedKeys = new[] { "FLAG", "TOKEN", "BROWSER_INFO", "IP_ADDRESS", "DEVICE_ID",
                  "DEVICE_TYPE","BROWSER_NAME","BROWSER_VERSION","DEVICE_OS","RAW_DEVICE_DATA",
                  "LOGIN_STATUS","ENTRY_FROM"
                };

                var data = ApiHelper.ToObjectDictionary(rawData);

                var selectedData = data
                            .Where(kvp => allowedKeys.Contains(kvp.Key))
                            .ToDictionary(kvp => kvp.Key, kvp => kvp.Value);



                var filterKeys = ApiHelper.GetFilteredKeys(selectedData);
                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: selectedData,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudPortalLoginHistoryDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);

                return outObj;
            }, nameof(CrudPortalLoginHistory), out _, skipTokenCheck: false));
        }

        [HttpPost("Logout")] //5.
        public IActionResult Logout([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    userId: pJWT_USERID,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactCrudPortalLoginHistoryDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;
            }, nameof(Logout), out _, skipTokenCheck: false));
        }


        [HttpPost("GetWebPortalUserMenuRights")]
        public IActionResult GetWebPortalUserMenuRights([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperObjectData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId:pJWT_USERID,
                    includeTotalCount: true,
                    includeWhere: false
                );

                DataTable dt = _core.ExecProcDt("ReactWebPortalUserMenuRights", paramList.ToArray());
                //ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                //&& data["FLAG"]?.ToString() == "USER_MENU_LIST"
                if (outObj.StatusCode == 200   )
                {
                    var flag = data["FLAG"]?.ToString();

                    var flatMenuList = dt.AsEnumerable()
                        .Select(r => new MenuItem
                        {
                            MENU_MAS_ID = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["MENU_MAS_ID"]?.ToString() ?? "" : "",// : null,
                            MENUID = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["MENUID"].ToString() ?? "" : "",//  : null,
                            MENUNM = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["MENUNM"].ToString() ?? "" : "",//  : null,
                            MENUGROUP = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["MENUGROUP"].ToString() ?? "" : "",//  : null,
                            PARENTID = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["PARENTID"]?.ToString() ?? "" : "",//  : null,
                            PARENTMENU = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["PARENTMENU"]?.ToString() ?? "" : "",// : null,
                            PATH = (flag == "USER_MENU_LIST") ? r["PATH"]?.ToString() ?? "" : "",// : null,
                            ICON = (flag == "USER_MENU_LIST" || flag == "USER_MENU_RIGHTS") ? r["ICON"]?.ToString() ?? "" : "",// : null,
                            MENU_HAS_ACCESS = ( flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["MENU_HAS_ACCESS"]) : 0,
                            //28072026
                            CAN_CREATE = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["CAN_CREATE"]) : 0,
                            CAN_UPDATE = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["CAN_UPDATE"]) : 0,
                            CAN_DELETE = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["CAN_DELETE"]) : 0,

                            //28072026
                            C_USER_ACCESS = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["C_USER_ACCESS"]) : 0,
                            U_USER_ACCESS = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["U_USER_ACCESS"]) : 0,
                            D_USER_ACCESS = (flag == "USER_MENU_RIGHTS") ? Convert.ToInt32(r["D_USER_ACCESS"]) : 0,
                            ID = (flag == "USER_MENU_RIGHTS") ? r["ID"]?.ToString() ?? "" : "",// : null,
                            MENU_RIGHT_ID = (flag == "USER_MENU_RIGHTS") ? r["MENU_RIGHT_ID"]?.ToString() ?? "" : "",// : null,
                            STATUS = r["STATUS"].ToString() == "Y",
                            LEVEL = Convert.ToInt32(r["LEVEL"]),
                            HierarchyPath = r["HierarchyPath"].ToString() ?? ""
                        })
                        .ToList();

                    // Build lookup
                    //var lookup = flatMenuList
                    //     .GroupBy(x => x.MENUID)
                    //     .ToDictionary(g => g.Key, g => g.First());
                    //
                    var lookup = new Dictionary<string, MenuItem>();
                    foreach (var item in flatMenuList)
                    {
                        // Composite key avoids duplicate key error
                        var key = $"{item.MENUID}|{item.PARENTMENU}|{item.PARENTID}";
                        if (!lookup.ContainsKey(key))
                            lookup[key] = item;
                    }

                    // Build tree
                    var rootItems = new List<MenuItem>();

                    // Step 1: Attach menus according to hierarchy rules
                    foreach (var item in flatMenuList)
                    {
                        if (string.IsNullOrEmpty(item.PARENTMENU) && string.IsNullOrEmpty(item.PARENTID))
                        {
                            rootItems.Add(item); // Root menu
                        }
                        else if (string.IsNullOrEmpty(item.PARENTID) && !string.IsNullOrEmpty(item.PARENTMENU))
                        {
                            // Find parent using composite key
                            var parentKey = $"{item.PARENTMENU}|{""}|{""}";
                            if (lookup.ContainsKey(parentKey))
                                lookup[parentKey].Children.Add(item);
                        }
                        else if (!string.IsNullOrEmpty(item.PARENTID) && !string.IsNullOrEmpty(item.PARENTMENU))
                        {
                            var parentKey = $"{item.PARENTID}|{item.PARENTMENU}|{""}";
                            if (lookup.ContainsKey(parentKey))
                                lookup[parentKey].Children.Add(item);
                        }
                        else
                        {
                            rootItems.Add(item); // fallback
                        }
                    }
                    // Filter inactive recursively
                    void FilterMenu(MenuItem menu)
                    {
                        menu.Children = menu.Children
                            .Where(c => c.STATUS)
                            .OrderBy(c => c.MENUID)
                            .ToList();
                        foreach (var child in menu.Children)
                            FilterMenu(child);
                    }
                    foreach (var root in rootItems.Where(x => x.STATUS))
                        FilterMenu(root);

                    // Convert to dictionary (for JSON output)
                    outObj.DataObject = ConvertToDict(rootItems, flag!);
                }
                
                return outObj;


            }, nameof(GetWebPortalUserMenuRights), out _, skipTokenCheck: false));
        }

        List<Dictionary<string, object>> ConvertToDict(List<MenuItem> menus, string flag)
        {
            

            return menus.Select(m =>
            {
                
                var dict = new Dictionary<string, object>();
                // Always include common fields
                dict["MENUID"] = m.MENUID ?? "";
                dict["MENUNM"] = m.MENUNM ?? "";
                dict["MENUGROUP"] = m.MENUGROUP ?? "";
                dict["PARENTID"] = m.PARENTID ?? "";
                dict["PARENTMENU"] = m.PARENTMENU ?? "";

                dict["STATUS"] = m.STATUS ? "Y" : "N";
                dict["LEVEL"] = m.LEVEL.ToString();

                if (flag == "USER_MENU_RIGHTS")
                {
                    dict["MENU_HAS_ACCESS"] = m.MENU_HAS_ACCESS.ToString();
                    //28072026
                      dict["CAN_CREATE"] = m.CAN_CREATE.ToString();
                      dict["CAN_UPDATE"] = m.CAN_UPDATE.ToString();
                      dict["CAN_DELETE"] = m.CAN_DELETE.ToString();
                    //28072026
                    dict["C_USER_ACCESS"] = m.C_USER_ACCESS.ToString();
                    dict["U_USER_ACCESS"] = m.U_USER_ACCESS.ToString();
                    dict["D_USER_ACCESS"] = m.D_USER_ACCESS.ToString();
                    dict["ID"] = m.ID ?? "";
                    dict["MENU_RIGHT_ID"] = m.MENU_RIGHT_ID ?? "";
                    dict["ICON"] = m.ICON ?? "";

                }
                if (flag == "USER_MENU_LIST")
                {
                    dict["PATH"] = m.PATH ?? "";
                    dict["ICON"] = m.ICON ?? "";
                }

              

                // Children recursive call (only if not empty)
                var children = ConvertToDict(m.Children, flag);
                if (children.Any())
                {
                    dict["Children"] = children;
                }

                return dict;

            }).ToList();

           

        }


        [HttpPost("CrudWebPortalUserMenuRights")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudWebPortalUserMenuRights([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudWebPortalUserMenuRights", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudWebPortalUserMenuRights), out _, skipTokenCheck: false));

        }


        //6.

        //[HttpPost("GetConstructionWorkDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetConstructionWorkDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        //DataTable dt = _core.ExecProcdt("ReactConstructionWorkDetails", paramList.ToArray());
        //        //ApiHelper.SetDataTableListOutput(dt, outObj);

        //        DataSet ds = _core.ExecProcDs("ReactConstructionWorkDetails", paramList.ToArray());

        //        DataTable dt = (ds != null && ds.Tables.Count > 0) ? ds.Tables[0] : new DataTable();
        //        ApiHelper.SetDataTableListOutput(dt, outObj); //ds.Tables[0]
        //        SetOutput(pStatus, pMsg, outObj);

        //        // COLUMN LIST (Table 1)
        //        if (ds != null && ds.Tables.Count > 1 && ds.Tables[1] != null && ds.Tables[1].Rows.Count > 0)
        //        {
        //            outObj.ExtraData["COLUMN_LIST"] =
        //               ds.Tables[1].Rows[0]["COLUMN_JSON"]?.ToString() ?? "[]";
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetConstructionWorkDetails), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetConstructionWorkDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionWorkDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactConstructionWorkDetails");

            }, nameof(GetConstructionWorkDetails), out _, skipTokenCheck: false));
        }


        //7 19082026_1
        [HttpPost("GetConstructionFormFieldDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionFormFieldDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactConstructionFormFieldData", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);



                return outObj;

            }, nameof(GetConstructionFormFieldDetails), out _, skipTokenCheck: false));


        }

        //8
        [HttpPost("GetConstructionStagesDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionStagesDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactConstructionStageMasterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(GetConstructionFormFieldDetails), out _, skipTokenCheck: false));


        }

        //9
        [HttpPost("CrudConstructionWorkDetails_Single")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstructionWorkDetails_Single([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId:pJWT_USERID,
                    includeRetId:false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstructionWorkDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(GetConstructionFormFieldDetails), out _, skipTokenCheck: false));


        }
        

        //10
        [HttpPost("CrudConstructionWorkDetails")]
        [CheckMenuAccess("AUTO")]
        //CrudConstructionWorkDetailsWithImage
        public IActionResult CrudConstructionWorkDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                // Remove FILE_STATUS from raw input string
                if (!string.IsNullOrEmpty(input))
                {
                    var jObj = Newtonsoft.Json.Linq.JObject.Parse(input);
                    jObj.Remove("FILE_STATUS");
                    jObj.Remove("P_FILE_STATUS");
                    jObj.Remove("M_FILE_STATUS");
                    jObj.Remove("L_FILE_STATUS");
                    input = jObj.ToString();
                }


                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                string? cwStagesValue = data.ContainsKey("STAGES_MAS_ID") ? data["STAGES_MAS_ID"]?.ToString() : "0";

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstructionWorkDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);

                if (outObj.StatusCode == 200 &&  (data["STAGES_MAS_ID"]?.ToString() == "1" || data["STAGES_MAS_ID"]?.ToString() =="7" || data["STAGES_MAS_ID"]?.ToString() == "9" || data["STAGES_MAS_ID"]?.ToString() == "10"))
                {
                    // Step 1: Validate & handle file uploads
                    if (files != null && files.Count > 0)
                    {
                        // Add FLAG to indicate existing record
                        // You can set the flag value depending on your logic, e.g., "EXISTS" or true/false
                        data["FLAG"] = "SAVE";
                        data["TABLE_FLAG"] = "CONSTRUCTION_WORK";
                        // Convert updated dictionary back to JSON string for CrudConstructionImages
                        string updatedInput = JsonConvert.SerializeObject(data);
                        // Directly call the other method internally
                        var imagesResult = CrudConstructionImages(updatedInput, files) as ObjectResult;

                        // Merge status/message if needed
                        if (imagesResult?.Value is WrapperCrudObjectData imgOut)
                        {
                            outObj.Message += " | " + imgOut.Message;
                        }
                    }
                }
                return outObj;

            }, nameof(CrudConstructionWorkDetails), out _, skipTokenCheck: false));

        }
        
        //10
        [HttpPost("CrudConstructionImages")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstructionImages([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );

                var allowedKeys = new[] { "CW_CODE", "STAGES_MAS_ID","DOC_MAS_ID","FLAG","TABLE_FLAG" };

                var data = ApiHelper.ToObjectDictionary(rawData);

                var selectedData = data
                            .Where(kvp => allowedKeys.Contains(kvp.Key))
                            .ToDictionary(kvp => kvp.Key, kvp => kvp.Value);



                var filterKeys = ApiHelper.GetFilteredKeys(selectedData);
                string? pFLAG = string.Empty;
                string? pTABLE_FLAG = string.Empty;
                if (selectedData.ContainsKey("FLAG"))
                {
                    pFLAG = selectedData["FLAG"]?.ToString();
                }
                if (selectedData.ContainsKey("TABLE_FLAG"))
                {
                    pTABLE_FLAG = selectedData["TABLE_FLAG"]?.ToString();
                }
                if (files != null && files.Count > 0 && pFLAG=="SAVE"  )
                {

                    // ✅ Max 5 files
                    if (files.Count > 5)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "You can upload a maximum of 5 files.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf" };

                    

                    foreach (var file in files)
                    {
                        string FileName = string.Empty;
                        string FilePath = string.Empty;
                        string ext = string.Empty;
                        if (file.Length > 0)
                        {
                             ext = Path.GetExtension(file.FileName).ToLower();
                            if (!allowedExt.Contains(ext))
                            {
                                outObj.StatusCode = 500;
                                outObj.Message = "Only JPG, PNG, and PDF files are allowed.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }
                            // ✅ Compute file hash
                            string fileHash;
                            using (var md5 = System.Security.Cryptography.MD5.Create())
                            using (var stream = file.OpenReadStream())
                            {
                                var hash = md5.ComputeHash(stream);
                                fileHash = BitConverter.ToString(hash).Replace("-", "").ToLower();
                            }

                            

                            // ✅ Save fileHash for later DB update
                            selectedData["FILE_HASH"] = fileHash;
                            
                        }
                        // Step 2: Build SQL parameters (advanced dynamic approach)
                        var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                            data: selectedData,
                            keys: filterKeys,
                            mpSeatId: pJWT_MP_SEAT_ID,
                            userId: pJWT_USERID,
                            includeRetId: true
                        );

                        DataTable dt = _core.ExecProcDt("ReactCrudConstructionImages", paramList.ToArray());
                        SetOutputParamsWithRetId(pStatus, pMsg,pRetId, outObj);

                        if (outObj.StatusCode == 200)
                        {                            

                            if (pFLAG =="SAVE")
                            {
                                var storageRoot = _settings.BasePath;
                                string? cwCodeValue = null;
                                string? cwStagesValue = null;
                                cwCodeValue = selectedData.ContainsKey("CW_CODE") ? selectedData["CW_CODE"]?.ToString() : "UNKNOWN";
                                cwStagesValue = selectedData.ContainsKey("STAGES_MAS_ID") ? selectedData["STAGES_MAS_ID"]?.ToString() : "0";
                                string baseFolder = string.Empty;

                                if (pTABLE_FLAG == "CONSTRUCTION_WORK")
                                {
                                     baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/Construction/{cwCodeValue}";
                                }
                                if (pTABLE_FLAG == "CONSTRUCTION_INSPECTION")
                                {
                                     baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/Inspection/{cwCodeValue}";
                                }
                                string finalFolder = Path.Combine(storageRoot, baseFolder);
                                if (!Directory.Exists(finalFolder))
                                {
                                    Directory.CreateDirectory(finalFolder);
                                }

                                // Build file name safely
                                FileName = $"{cwCodeValue}_{cwStagesValue}_{outObj.RetID}{ext}";
                                FilePath = Path.Combine(baseFolder, FileName);
                                string FileFinalPath = Path.Combine(finalFolder, FileName);

                                // ✅ If file already exists, delete it before saving
                                if (System.IO.File.Exists(FileFinalPath))
                                {
                                    System.IO.File.Delete(FileFinalPath);
                                }

                                // ✅ Save the uploaded file to server
                                using (var stream = new FileStream(FileFinalPath, FileMode.Create))
                                {
                                    //await file.CopyToAsync(stream); // file is IFormFile
                                    file.CopyTo(stream); // sync version
                                }
                                // Relative path for DB (use forward slashes)

                                string relativePath = string.Empty;

                                if (pTABLE_FLAG == "CONSTRUCTION_WORK")
                                {
                                     relativePath = $"image/MP_{pJWT_MP_SEAT_ID}/Construction/{cwCodeValue}/{FileName}";
                                }
                                if (pTABLE_FLAG == "CONSTRUCTION_INSPECTION")
                                {
                                    relativePath = $"image/MP_{pJWT_MP_SEAT_ID}/Inspection/{cwCodeValue}/{FileName}";
                                }

                                string userId = pJWT_USERID.ToString();

                                string vQryUpdateStatus = $@"
                                        {ApiHelper.GetSetContextInfoSql(userId)}

                                    UPDATE CONSTRUCTION_DOCUMENT_MASTER SET 
                                           FILE_NAME={SqlLiteral(FileName)},
                                           FILE_PATH={SqlLiteral(relativePath)}
                                     WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                           AND DOC_MAS_ID='" + outObj.RetID + "' ";
                                _core.ExecNonQuery(vQryUpdateStatus);
                            }
                        }


                    }

                }
                if (pFLAG == "DELETE")
                {

                        string? pFILE_PATH = string.Empty;
                        if (data.ContainsKey("FILE_PATH"))
                        {
                            pFILE_PATH = data["FILE_PATH"]?.ToString();
                        }

                        if (!string.IsNullOrEmpty(pFILE_PATH))
                        {
                            // Step 1: Build SQL parameters (advanced dynamic approach)
                            var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                                data: selectedData,
                                keys: filterKeys,
                                mpSeatId: pJWT_MP_SEAT_ID,
                                userId: pJWT_USERID,
                                includeRetId: true
                            );

                            DataTable dt = _core.ExecProcDt("ReactCrudConstructionImages", paramList.ToArray());
                            SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                            if (outObj.StatusCode == 200)
                            {

                                   // Base folder
                                   string? baseFolderPath = _settings.BasePath;

                                    // Build full file path
                                    string? fullFilePath = Path.Combine(baseFolderPath, pFILE_PATH.Replace("/", "\\"));
                            // ✅ Step 1: Delete file if exists
                            if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);
                                // ✅ Step 2: Check parent folder
                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                         Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true); // delete folder if empty
                                }
                            }

                            }
                        }
                }
                return outObj;

            }, nameof(CrudConstructionImages), out _, skipTokenCheck: false));


        }

        //11 19082026_1
        [HttpPost("GetConstructionDocumentMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionDocumentMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactConstructionDocumentMasterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(GetConstructionDocumentMasterDetails), out _, skipTokenCheck: false));


        }

        //12
        [HttpPost("CrudConstructionFormFieldDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstructionFormFieldDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstructionFormFieldMas", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudConstructionFormFieldDetails), out _, skipTokenCheck: false));


        }

        //11
        [HttpPost("GetConstructionFormFieldMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionFormFieldMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactConstructionFormFieldMasterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                
                return outObj;

            }, nameof(GetConstructionFormFieldMasterDetails), out _, skipTokenCheck: false));


        }


        //12
        [HttpPost("GetInspectionProgessStatusDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetInspectionProgessStatusDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactInspectionProgessStatusDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(GetInspectionProgessStatusDetails), out _, skipTokenCheck: false));


        }

        [HttpPost("CrudConstructionInspectionDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstructionInspectionDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling( () =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstructionInspectionDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200 && files != null && files.Count > 0)
                {

                    data["TABLE_FLAG"] = "CONSTRUCTION_INSPECTION";
                    // Get OTP_SMS_STATUS from DB
                    string? pQry = @"SELECT DISTINCT INSPECTION_ID FROM CONSTRUCTION_INSPECTION_DETAILS WHERE MP_SEAT_ID = @MP_SEAT_ID AND ID=@ID";

                    string? inspectionId = Convert.ToString(
                       _core.ExecScalarText(
                            pQry,
                             new[] { 
                                 new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID) ,
                                 new SqlParameter("@ID", outObj.RetID)

                             }
                        )
                     );
                    data["CW_CODE"] = inspectionId ?? "";
                    data["STAGES_MAS_ID"] = Convert.ToString(outObj.RetID);
                    // Convert updated dictionary back to JSON string for CrudConstructionImages
                    string updatedInput = JsonConvert.SerializeObject(data);
                    // Directly call the other method internally
                    var imagesResult = CrudConstructionImages(updatedInput, files) as ObjectResult;

                    //// Merge status/message if needed
                    if (imagesResult?.Value is WrapperCrudObjectData imgOut)
                    {
                        outObj.Message += "  " + imgOut.Message;
                    }
                }
                return outObj;

            }, nameof(CrudConstructionInspectionDetails), out _, skipTokenCheck: false));


        }

        

        //[HttpPost("GetConstructionInspectionDetails")]
        //[CheckMenuAccess("VIEW")]
        //public  IActionResult GetConstructionInspectionDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactConstructionInspectionDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetConstructionInspectionDetails), out _, skipTokenCheck: false));

        //}

        [HttpPost("GetConstructionInspectionDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionInspectionDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                
                return ExecuteUniversalList(input, "ReactConstructionInspectionDetails");

            }, nameof(GetConstructionInspectionDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetConstructionInspectionReportDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetConstructionInspectionReportDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactConstructionInspectionReports", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetConstructionInspectionReportDetails), out _, skipTokenCheck: false));

        //}

        [HttpPost("GetConstructionInspectionReportDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionInspectionReportDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                return ExecuteUniversalList(input, "ReactConstructionInspectionReports");

            }, nameof(GetConstructionInspectionReportDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudConstructionInspectionDelayedDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstructionInspectionDelayedDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

              

                DataTable dt = _core.ExecProcDt("ReactCrudConstructionInspectionDelayedDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudConstructionInspectionDetails), out _, skipTokenCheck: false));

        }


        [HttpPost("CrudVisitorConstructionWorkDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorConstructionWorkDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorConstructionWorkDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);

                if (outObj.StatusCode == 200 && files != null && files.Count > 0)
                {
                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf" };
                    foreach (var file in files)
                    {
                        string FileName = string.Empty;
                        string FilePath = string.Empty;
                        string ext = string.Empty;
                        if (file.Length > 0)
                        {
                            ext = Path.GetExtension(file.FileName).ToLower();
                            if (!allowedExt.Contains(ext))
                            {
                                outObj.StatusCode = 500;
                                outObj.Message = "Only JPG, PNG, and PDF files are allowed.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }
                            var storageRoot = _settings.BasePath;
                            string baseFolder = string.Empty;
                            baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/visitorAttachedFiles/";
                           
                            string finalFolder = Path.Combine(storageRoot, baseFolder);
                            if (!Directory.Exists(finalFolder))
                            {
                                Directory.CreateDirectory(finalFolder);
                            }

                            // Build file name safely
                            FileName = $"{pJWT_MP_SEAT_ID}_{outObj.RetID}{ext}";
                            FilePath = Path.Combine(baseFolder, FileName).Replace("\\", "/"); 
                            string FileFinalPath = Path.Combine(finalFolder, FileName);

                            // ✅ If file already exists, delete it before saving
                            if (System.IO.File.Exists(FileFinalPath))
                            {
                                System.IO.File.Delete(FileFinalPath);
                            }

                            // ✅ Save the uploaded file to server
                            using (var stream = new FileStream(FileFinalPath, FileMode.Create))
                            {
                                //await file.CopyToAsync(stream); // file is IFormFile
                                file.CopyTo(stream); // sync version
                            }
                            string userId = pJWT_USERID.ToString();

                            string vQryUpdateStatus = $@"
                                {ApiHelper.GetSetContextInfoSql(userId)}

                               UPDATE VISITOR SET 
                                    VIS_INWARD_DOCUMENT={SqlLiteral(FileName)},
                                    VIS_INWARD_DOCUMENT_PATH={SqlLiteral(FilePath)} 
                               WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}  
                                     AND VIS_SRNO={SqlLiteral(outObj.RetID.ToString())}";
                            _core.ExecNonQuery(vQryUpdateStatus);


                        }
                    }
                }
                
                return outObj;

            }, nameof(CrudVisitorConstructionWorkDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetConstructionVisitorDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetConstructionVisitorDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactConstructionVisitorDetailsList", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetConstructionVisitorDetails), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetConstructionVisitorDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstructionVisitorDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                return ExecuteUniversalList(input, "ReactConstructionVisitorDetailsList");

            }, nameof(GetConstructionVisitorDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudPortalRoleDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudPortalRoleDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudPortalRoleDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudPortalRoleDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("GetPortalRoleMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetPortalRoleMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters using helper
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    includeTotalCount: false,
                    includeWhere: false
                );

                // Step 3: Execute stored procedure
                DataTable dt = _core.ExecProcDt("ReactPortalRoleMasterDetails", paramList.ToArray());

                // Step 4: Populate output object
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                return outObj;


            }, nameof(GetPortalRoleMasterDetails), out _, skipTokenCheck: false));
        }


        //[HttpPost("GetWebPortalUserRegDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetWebPortalUserRegDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            userId: pJWT_USERID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pMENU_CRUD_ACCESS = new SqlParameter("@pMENU_CRUD_ACCESS", SqlDbType.VarChar,10)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pMENU_CRUD_ACCESS);

        //        DataTable dt = _core.ExecProcDt("ReactWebPortalUserRegDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        //Get Menu Crud Access For Login Userid 
        //        //if (dt != null && dt.Rows.Count > 0)
        //        //{
        //        //    var row = dt.AsEnumerable().FirstOrDefault(r => r["USERID"]?.ToString() == pJWT_USERID);
        //        //    if (row != null && dt.Columns.Contains("MENU_CRUD_ACCESS"))
        //        //    {
        //        //        outObj.ExtraData["MENU_CRUD_ACCESS"] = row["MENU_CRUD_ACCESS"]?.ToString() ?? "";
        //        //    }
        //        //}

        //        outObj.ExtraData["MENU_CRUD_ACCESS"] = Convert.ToString(pMENU_CRUD_ACCESS.Value) ?? "false";

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetWebPortalUserRegDetails), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetWebPortalUserRegDetails")] //48
        [CheckMenuAccess("VIEW")]
        public IActionResult GetWebPortalUserRegDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactWebPortalUserRegDetails",
                       new List<OutParamSpec>
                       {
                           new OutParamSpec
                           {
                               Name = "MENU_CRUD_ACCESS",
                               Type = SqlDbType.VarChar,
                               Size = 10

                           }
                        },
                     "API_WEB_PORTAL");

            }, nameof(GetWebPortalUserRegDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudWebPortalUserDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudWebPortalUserDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudWebPortalUserDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudWebPortalUserDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetUserLocationMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetUserLocationMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactUserLocationMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetUserLocationMasterDetails), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetUserLocationMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetUserLocationMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                return ExecuteUniversalList(input, "ReactUserLocationMasterDetails");

            }, nameof(GetUserLocationMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudUserLocationMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudUserLocationMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg,_) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudUserLocationMasterDetails", paramList.ToArray());
                SetOutputParams(pStatus, pMsg,  outObj);
                return outObj;

            }, nameof(CrudUserLocationMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetReasonMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetReasonMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactReasonMasterDetails", paramList.ToArray());

        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetReasonMasterDetails), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetReasonMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetReasonMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactReasonMasterDetails");

            }, nameof(GetReasonMasterDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudReasonMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudReasonMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudReasonMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudReasonMasterDetails), out _, skipTokenCheck: false));

        }

        //19082026
        [HttpPost("UpdateRowOrderFromCSV")]
        [CheckMenuAccess("AUTO")]
        public IActionResult UpdateRowOrderFromCSV([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactUpdateRowOrderFromCSV", paramList.ToArray());
                SetOutputParams(pStatus, pMsg,  outObj);
                return outObj;

            }, nameof(UpdateRowOrderFromCSV), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetVisitorDetailsList")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVisitorDetailsList([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pTotalAmount = new SqlParameter("@pTotalAmount", SqlDbType.Int)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pTotalAmount);

        //        DataTable dt = _core.ExecProcDt("ReactVisitorDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // Read @pTotalAmount output value safely
        //        if (pTotalAmount.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["TotalAmount"] = Convert.ToInt32(pTotalAmount.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetVisitorDetailsList), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetVisitorDetailsList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorDetailsList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactVisitorDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "TotalAmount",
                             Type = SqlDbType.Int
                         }
                      });

            }, nameof(GetVisitorDetailsList), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudAppointmentDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAppointmentDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                data["ENTRY_FROM"] = "PORTAL";

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudAppointmentDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudAppointmentDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetAppointmentDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetAppointmentDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactAppointmentDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetAppointmentDetails), out _, skipTokenCheck: false));


        //}


        [HttpPost("GetAppointmentDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAppointmentDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactAppointmentDetails");

            }, nameof(GetAppointmentDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetShokLetterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetShokLetterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactShokLetterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetShokLetterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetShokLetterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetShokLetterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactShokLetterDetails");

            }, nameof(GetShokLetterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudShokLetterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudShokLetterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudShokLetterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudShokLetterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetMediaCategoryDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetMediaCategoryDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactMediaCategoryDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetMediaCategoryDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetMediaCategoryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetMediaCategoryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactMediaCategoryDetails");

            }, nameof(GetMediaCategoryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudMediaCategoryDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudMediaCategoryDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {

               var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

               );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? userId = pJWT_USERID.ToString();

                if (data["FLAG"]?.ToString() == "SAVE")
                {
                    if (!(files != null && files.Count > 0))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Media Cover file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                }
                if (data["FLAG"]?.ToString() == "DELETE")
                {
                
                    string? pQry = @"SELECT TOP 1 IMAGE_PATH FROM MEDIA_ALBUM_CATEGORY  WHERE MP_SEAT_ID = @MP_SEAT_ID AND MEDIA_ALBUM_ID=@MEDIA_ALBUM_ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                                   new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                                   new SqlParameter("@MEDIA_ALBUM_ID", data["MEDIA_ALBUM_ID"]?.ToString())
                
                               }
                          )
                       );
                }

            if (data["FLAG"]?.ToString() == "UPDATE")
            {
                string? newMediaDate = data["MEDIA_DATE"]?.ToString();
                // Get old MEDIA_DATE from DB
                string? oldMediaDate = Convert.ToString(_core.ExecScalarText(
                    @"SELECT TOP 1 FORMAT(MEDIA_DATE,'dd-MM-yyyy') 
                                  FROM MEDIA_ALBUM_CATEGORY  
                                  WHERE MP_SEAT_ID=@MP_SEAT_ID AND MEDIA_ALBUM_ID=@MEDIA_ALBUM_ID",
                                        new[]
                                        {
                                            new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                                            new SqlParameter("@MEDIA_ALBUM_ID", data["MEDIA_ALBUM_ID"]?.ToString())
                                        }
                ));

                if (!string.IsNullOrEmpty(oldMediaDate) && oldMediaDate != newMediaDate)
                {
                    // Move all images for this album to new MEDIA_DATE folder
                    string? oldFolder = Path.Combine(_settings.BasePath, $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{oldMediaDate}");
                    string? newFolder = Path.Combine(_settings.BasePath, $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{newMediaDate}");
                    string? pMediaAlbumId = data["MEDIA_ALBUM_ID"]?.ToString();

                    if (!Directory.Exists(newFolder))
                        Directory.CreateDirectory(newFolder);
                        /* Start Media Cover Image */
                        string pMCqry = @"
                           SELECT  IMAGE, IMAGE_PATH
                           FROM MEDIA_ALBUM_CATEGORY
                           WHERE MP_SEAT_ID = @SeatId
                             AND MEDIA_ALBUM_ID = @AlbumId";

                        DataTable dtCoverImages = _core.ExecDtText(
                            pMCqry,
                            new[]
                            {
                                  new SqlParameter("@SeatId", pJWT_MP_SEAT_ID),
                                  new SqlParameter("@AlbumId", pMediaAlbumId),
                            }
                        );
                        foreach (DataRow row in dtCoverImages.Rows)
                        {
                            string? imagePathValue = row["IMAGE_PATH"]?.ToString();
                            if (!string.IsNullOrEmpty(imagePathValue))
                            {
                                string? oldFilePath = Path.Combine(_settings.BasePath, imagePathValue.Replace("/", "\\"));

                                if (System.IO.File.Exists(oldFilePath))
                                {
                                    string? imageName = row["IMAGE"]?.ToString();
                                    if (!string.IsNullOrEmpty(imageName))
                                    {
                                        string? newFilePath = Path.Combine(newFolder, imageName);
                                        System.IO.File.Move(oldFilePath, newFilePath);
                                        string newRelativePath = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{newMediaDate}/{row["IMAGE"]}";

                                        string vQryNewMCPathStatus = $@"
                                                {ApiHelper.GetSetContextInfoSql(userId)}
                                             UPDATE MEDIA_ALBUM_CATEGORY 
                                                  SET IMAGE_PATH={SqlLiteral(newRelativePath)}, 
                                                      CUSER={SqlLiteral(userId)}, 
                                                      CDATETIME=GETDATE() 
                                             WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                                  AND MEDIA_ALBUM_ID={SqlLiteral(pMediaAlbumId!)}" ;
                                        
                                        _core.ExecNonQuery(vQryNewMCPathStatus);
                                    }
                                    

                                }
                            }
                                
                            
                        }

                        /* End Media Cover Image */
                        /* Start Medial Album Details  -29-09-2025*/
                        string pMqry = @"
                           SELECT MEDIA_ALBUM_DET_ID, IMAGE, IMAGE_PATH
                           FROM MEDIA_ALBUM_DETAILS
                           WHERE MP_SEAT_ID = @SeatId
                             AND MEDIA_ALBUM_ID = @AlbumId";

                    // Get all images for this album
                         DataTable dtImages = _core.ExecDtText(
                           pMqry,
                           new[]
                           {
                               new SqlParameter("@SeatId", pJWT_MP_SEAT_ID),
                               new SqlParameter("@AlbumId", pMediaAlbumId),
                           }
                          );


                        foreach (DataRow row in dtImages.Rows)
                        {
                            string? imagePathValue = row["IMAGE_PATH"]?.ToString();
                            if (!string.IsNullOrEmpty(imagePathValue))
                            {
                                string? oldFilePath = Path.Combine(_settings.BasePath, imagePathValue.Replace("/", "\\"));
                                if (System.IO.File.Exists(oldFilePath))
                                {
                                    string? imageName = row["IMAGE"]?.ToString();
                                    if (!string.IsNullOrEmpty(imageName))
                                    {
                                        string newFilePath = Path.Combine(newFolder, imageName);
                                        System.IO.File.Move(oldFilePath, newFilePath);
                                        string newRelativePath = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{newMediaDate}/{row["IMAGE"]}";

                                        string vQryNewPathStatus = $@"
                                               {ApiHelper.GetSetContextInfoSql(userId)}
                                             UPDATE MEDIA_ALBUM_DETAILS SET 
                                                    IMAGE_PATH={SqlLiteral(newRelativePath)}, 
                                                    CUSER = {SqlLiteral(userId)},
                                                    CDATETIME = GETDATE()
                                             WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}
                                                   AND MEDIA_ALBUM_DET_ID={SqlLiteral(row["MEDIA_ALBUM_DET_ID"].ToString())}";
                                        _core.ExecNonQuery(vQryNewPathStatus);

                                    }
                                    
                                }
                            }
                            
                            
                        }
                   /* End Media Album Details  -29-09-2025*/
                        // Remove old folder if empty
                        if (Directory.Exists(oldFolder) && !Directory.EnumerateFileSystemEntries(oldFolder).Any())
                            Directory.Delete(oldFolder, true);
                    }

                }

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudMediaCategoryDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if (data["FLAG"]?.ToString() == "SAVE" || data["FLAG"]?.ToString() == "UPDATE")
                    {
                        
                        if (files != null && files.Count > 0)
                        {
                            if (files.Count > 1)
                            {
                                outObj.StatusCode = 500;
                                outObj.Message = "You can upload a maximum of One files.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }
                            //string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf" };
                            foreach (var file in files)
                            {
                                
                                string FileName = string.Empty;
                                string FilePath = string.Empty;
                                string ext = string.Empty;
                                if (file.Length > 0)
                                {
                                    var storageRoot = _settings.BasePath;
                                    string baseFolder = string.Empty;
                                    ext = Path.GetExtension(file.FileName).ToLower();
                                    baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{data["MEDIA_DATE"]}/";
                                    string finalFolder = Path.Combine(storageRoot, baseFolder);
                                    if (!Directory.Exists(finalFolder))
                                    {
                                        Directory.CreateDirectory(finalFolder);
                                    }
                                    // Build file name safely
                                    FileName = $"Media_Cover_{outObj.RetID}{ext}";
                                    FilePath = Path.Combine(baseFolder, FileName);
                                    string FileFinalPath = Path.Combine(finalFolder, FileName);
                                    // ✅ If file already exists, delete it before saving
                                    if (System.IO.File.Exists(FileFinalPath))
                                    {
                                        System.IO.File.Delete(FileFinalPath);
                                    }

                                    // ✅ Save the uploaded file to server
                                    using (var stream = new FileStream(FileFinalPath, FileMode.Create))
                                    {
                                        //await file.CopyToAsync(stream); // file is IFormFile
                                        file.CopyTo(stream); // sync version
                                    }
                                    // Relative path for DB (use forward slashes)

                                    string relativePath = string.Empty;
                                    relativePath = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{data["MEDIA_DATE"]}/{FileName}";

                                    string vQryUpdateStatus = $@"
                                           {ApiHelper.GetSetContextInfoSql(userId)}
                                       UPDATE MEDIA_ALBUM_CATEGORY SET 
                                               IMAGE={SqlLiteral(FileName)},
                                               IMAGE_PATH={SqlLiteral(relativePath)},
                                               CUSER = {SqlLiteral(userId)}, 
                                               CDATETIME = GETDATE()
                                        WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}  
                                             AND MEDIA_ALBUM_ID={SqlLiteral(outObj.RetID.ToString())}";
                                    _core.ExecNonQuery(vQryUpdateStatus);


                                }
                            }
                        }
                    }
                    if (data["FLAG"]?.ToString() == "DELETE")
                    {
                        
                        // Base folder
                        string baseFolderPath = _settings.BasePath;

                        // Build full file path
                        string? fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));
                        if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                        {
                            System.IO.File.Delete(fullFilePath);
                            // ✅ Step 2: Check parent folder
                            string? parentFolder = Path.GetDirectoryName(fullFilePath);
                            if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                     Directory.Exists(parentFolder) &&
                                    !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                            {
                                Directory.Delete(parentFolder, true); // delete folder if empty
                            }
                        }
                    }
                }
                return outObj;

            }, nameof(CrudMediaCategoryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudMediaAlbumDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudMediaAlbumDetails([FromForm] string input, [FromForm] List<IFormFile> files) //[FromForm] List<IFormFile> files
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                 string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? userId = pJWT_USERID.ToString();

                if (data["FLAG"]?.ToString() == "SAVE" || data["FLAG"]?.ToString() == "UPDATE")
                {
                    if (!(files != null && files.Count > 0))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Media Album file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files != null && files.Count > 0)
                    {
                        // ✅ Max 5 files
                        if (files.Count > 100)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of 100 files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".JPEG", ".png", ".pdf" };

                        foreach (var file in files)
                        {
                            string FileName = string.Empty;
                            string FilePath = string.Empty;
                            string ext = string.Empty;
                            if (file.Length > 0)
                            {
                                ext = Path.GetExtension(file.FileName).ToLower();
                                if (!allowedExt.Contains(ext))
                                {
                                    outObj.StatusCode = 500;
                                    outObj.Message = "Only JPG, PNG, and PDF files are allowed.";
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                    return outObj;
                                }

                            }
                            // Step 2: Build SQL parameters (advanced dynamic approach)
                            var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                                data: data,
                                keys: filterKeys,
                                mpSeatId: pJWT_MP_SEAT_ID,
                                userId: pJWT_USERID,
                                includeRetId: true
                            );
                            DataTable dt = _core.ExecProcDt("ReactCrudMediaAlbumDetails", paramList.ToArray());
                            SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                            if (outObj.StatusCode == 200)
                            {
                                try
                                {
                                    // 🔹 Get MEDIA_DATE (old date if update)
                                    string? pMedia_Date = Convert.ToString(_core.ExecScalarText(
                                        @"SELECT TOP 1 FORMAT(MEDIA_DATE,'dd-MM-yyyy') 
                                        FROM MEDIA_ALBUM_CATEGORY  
                                        WHERE MP_SEAT_ID=@MP_SEAT_ID AND MEDIA_ALBUM_ID=@MEDIA_ALBUM_ID",
                                        new[] {
                                         new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                                         new SqlParameter("@MEDIA_ALBUM_ID", data["MEDIA_ALBUM_ID"]?.ToString())
                                        }
                                    ));

                                    if (data["FLAG"]?.ToString() == "UPDATE")
                                    {
                                        string pQry = @"SELECT TOP 1 IMAGE_PATH FROM MEDIA_ALBUM_DETAILS  WHERE MP_SEAT_ID = @MP_SEAT_ID AND MEDIA_ALBUM_ID=@MEDIA_ALBUM_ID AND MEDIA_ALBUM_DET_ID=@MEDIA_ALBUM_DET_ID";
                                        // Get old MEDIA_DATE from DB (before update)
                                        pImagePath = Convert.ToString(
                                             _core.ExecScalarText(
                                                  pQry,
                                                   new[] {
                                                   new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID) ,
                                                   new SqlParameter("@MEDIA_ALBUM_ID",data["MEDIA_ALBUM_ID"]?.ToString()),
                                                   new SqlParameter("@MEDIA_ALBUM_DET_ID",data["MEDIA_ALBUM_DET_ID"]?.ToString())

                                                   }
                                              )
                                           );


                                        string baseFolderPath = _settings.BasePath;
                                        // Build full file path
                                        string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));
                                        if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                                        {
                                            System.IO.File.Delete(fullFilePath);
                                           
                                        }

                                    }

                                    var storageRoot = _settings.BasePath;
                                    string baseFolder = string.Empty;
                                    baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{pMedia_Date}";
                                    string finalFolder = Path.Combine(storageRoot, baseFolder);
                                    if (!Directory.Exists(finalFolder))
                                    {
                                        Directory.CreateDirectory(finalFolder);
                                    }
                                    if (!Directory.Exists(finalFolder))
                                    {
                                        Directory.CreateDirectory(finalFolder);
                                    }
                                    //string pCoverId  = data["MEDIA_ALBUM_ID"]?.ToString();

                                    //FileName = pCoverId+'_'+Path.GetFileName(file.FileName).Replace(" ", "_").Replace("(", "_").Replace(")", "").Replace("'", "");

                                    string? pCoverId = data["MEDIA_ALBUM_ID"]?.ToString();
                                    string fileName = Path.GetFileName(file.FileName)
                                                        .Replace(" ", "_")
                                                        .Replace("(", "_")
                                                        .Replace(")", "")
                                                        .Replace("'", "");
                                    FileName = pCoverId + "_" + fileName;


                                    FilePath = Path.Combine(baseFolder, FileName);
                                    string FileFinalPath = Path.Combine(finalFolder, FileName);

                                    // ✅ If file already exists, delete it before saving
                                    if (System.IO.File.Exists(FileFinalPath))
                                    {
                                        System.IO.File.Delete(FileFinalPath);
                                    }

                                    // ✅ Save the uploaded file to server
                                    using (var stream = new FileStream(FileFinalPath, FileMode.Create))
                                    {
                                        //await file.CopyToAsync(stream); // file is IFormFile
                                        file.CopyTo(stream); // sync version
                                    }
                                    // Relative path for DB (use forward slashes)

                                    string relativePath = $"image/MP_{pJWT_MP_SEAT_ID}/MediaAlbums/{pMedia_Date}/{FileName}";

                                    string vQryUpdateStatus = $@"
                                            {ApiHelper.GetSetContextInfoSql(userId)}
                                        UPDATE MEDIA_ALBUM_DETAILS SET 
                                               IMAGE={SqlLiteral(FileName)}, 
                                               IMAGE_PATH={SqlLiteral(relativePath)},
                                               CUSER={SqlLiteral(userId)},
                                               CDATETIME=GETDATE()
                                        WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                               AND MEDIA_ALBUM_DET_ID={SqlLiteral(outObj.RetID.ToString())}";
                                    _core.ExecNonQuery(vQryUpdateStatus);
                                }
                                catch(Exception Ex)
                                {
                                    string delQry = $@"
                                            {ApiHelper.GetSetContextInfoSql(userId)}
                                        DELETE FROM MEDIA_ALBUM_DETAILS 
                                        WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}
                                              AND MEDIA_ALBUM_DET_ID={SqlLiteral(outObj.RetID.ToString())}";
                                    _core.ExecNonQuery(delQry);
                                    outObj.StatusCode = 500;
                                    outObj.Message = "File upload failed. Record has been removed.-"+Ex.Message.ToString();
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                }


                            }

                        }


                    }
                }
                List<string> allPaths = new List<string>();
                if (data["FLAG"]?.ToString() == "DELETE" || data["FLAG"]?.ToString() == "DELETE_IMAGE" || data["FLAG"]?.ToString() == "UPDATE_DESCRIPTION")
                {
                    if (data["FLAG"]?.ToString() == "DELETE" || data["FLAG"]?.ToString() == "DELETE_IMAGE")
                    {

                        string deleteMediaCatIds = data.ContainsKey("MEDIA_ALBUM_ID")
                                 ? data["MEDIA_ALBUM_ID"]?.ToString() ?? outObj.RetID.ToString()
                           : outObj.RetID.ToString();

                        if (string.IsNullOrEmpty(deleteMediaCatIds))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "No IDs provided for deletion.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        string deleteMediaDetailIds = data.ContainsKey("MEDIA_ALBUM_DET_ID")
                             ? data["MEDIA_ALBUM_DET_ID"]?.ToString() ?? outObj.RetID.ToString()
                        : outObj.RetID.ToString();

                        if (string.IsNullOrEmpty(deleteMediaDetailIds))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "No IDs provided for deletion.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        // 1️⃣ Get files from MP_PROGRAMME

                        string pQry = $@"
                         SELECT IMAGE_PATH AS FILE_PATH FROM MEDIA_ALBUM_DETAILS 
                         WHERE MP_SEAT_ID = @MP_SEAT_ID AND MEDIA_ALBUM_ID IN ({deleteMediaCatIds}) 
                         AND MEDIA_ALBUM_DET_ID IN ({deleteMediaDetailIds}) ";

                        DataTable dtMAD = _core.ExecDtText(pQry,
                          new[]
                           {
                              new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                           }
                          );
                        // Combine both sets
                        allPaths = dtMAD.AsEnumerable()
                            .Select(r => r["FILE_PATH"]?.ToString())
                            .Where(p => !string.IsNullOrWhiteSpace(p))
                            .Select (p => p!)
                            .Distinct()
                            .ToList();



                    }

                    // Step 2: Build SQL parameters (advanced dynamic approach)
                    var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                        data: data,
                        keys: filterKeys,
                        mpSeatId: pJWT_MP_SEAT_ID,
                        userId: pJWT_USERID,
                        includeRetId: true
                    );
                    DataTable dt = _core.ExecProcDt("ReactCrudMediaAlbumDetails", paramList.ToArray());
                    SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                    if (outObj.StatusCode == 200)
                    {
                        if (data["FLAG"]?.ToString() == "DELETE"  || data["FLAG"]?.ToString() == "DELETE_IMAGE")
                        {
                            string baseFolderPath = _settings.BasePath;
                            foreach (var pPath in allPaths)
                            {
                                string fullFilePath = Path.Combine(baseFolderPath, pPath.Replace("/", "\\"));
                                if (!DeletePhysicalFileWithMessage(pPath, out string err))
                                {
                                    outObj.StatusCode = 400;
                                    outObj.Message = $"Failed to delete file: {pPath}. Error: {err}";
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                    return outObj;
                                }
                            }

                        }
                    }
                }

                return outObj;
                
            }, nameof(CrudMediaAlbumDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("DownloadImagesAsPdf")]
        [CheckMenuAccess("VIEW")]
        public IActionResult DownloadImagesAsPdf([FromBody] object input)
        {
            var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

            var data = ApiHelper.ToObjectDictionary(rawData);
            var filterKeys = ApiHelper.GetFilteredKeys(data);

            var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                data: data,
                keys: filterKeys,
                mpSeatId: pJWT_MP_SEAT_ID,
                includeTotalCount: false,
                includeWhere: false
            );

            DataTable dtImages = _core.ExecProcDt("ReactImagesAsPdf", paramList.ToArray());

            if (dtImages.Rows.Count == 0)
                return NotFound("No images found.");

            string? pID = data["ID"].ToString();
            byte[] pdfBytes;

            using (var ms = new MemoryStream())
            using (var doc = new iTextSharp.text.Document())
            {
                iTextSharp.text.pdf.PdfWriter.GetInstance(doc, ms);
                doc.Open();

                foreach (DataRow row in dtImages.Rows)
                {
                    string? imagePath = row["IMAGE_PATH"].ToString();
                    string? heading = row["IMAGE_TITLE"].ToString();
                    string? fullPath = Path.Combine(_settings.BasePath, imagePath.Replace("/", "\\"));

                    if (System.IO.File.Exists(fullPath))
                    {
                        var font = FontFactory.GetFont(FontFactory.HELVETICA_BOLD, 14, BaseColor.Black);
                        doc.Add(new Paragraph(heading, font));
                        doc.Add(new Paragraph("\n"));

                        var image = iTextSharp.text.Image.GetInstance(fullPath);
                        image.ScaleToFit(doc.PageSize.Width - 40, doc.PageSize.Height - 40);
                        image.Alignment = iTextSharp.text.Image.ALIGN_CENTER;
                        doc.Add(image);

                        doc.NewPage();
                    }
                }
                doc.Close();
                pdfBytes = ms.ToArray();
            }

            return File(pdfBytes, "application/pdf", $"MediaAlbum_{pID}.pdf");
        }


        //[HttpPost("GetAlbumCategoryDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetAlbumCategoryDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );



        //        var pGrandTotalCount = new SqlParameter("@pGrandTotalCount", SqlDbType.Int)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pGrandTotalCount);
                

        //        DataTable dt = _core.ExecProcDt("ReactAlbumCategoryDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // Read @pTotalAmount output value safely
        //        if (pGrandTotalCount.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["GrandTotalCount"] = Convert.ToInt32(pGrandTotalCount.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetAlbumCategoryDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetAlbumCategoryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAlbumCategoryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactAlbumCategoryDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "GrandTotalCount",
                             Type = SqlDbType.Int
                         }
                      });

            }, nameof(GetAlbumCategoryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudAlbumCategoryDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAlbumCategoryDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                string? userId = pJWT_USERID.ToString();

                if (flag =="SAVE")
                {
                    if (!(files != null && files.Count > 0))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Album Cover file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files.Count > 1)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "You can upload a maximum of One files.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    var file = files.First();
                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png" };
                    string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                    // Validate file extension
                    if (!allowedExt.Contains(ext))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    // Validate file size (max 2MB)
                    double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                    if (fileSizeInMB > 2)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = $"File '{file.FileName}' exceeds 2MB limit.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                }
                if (flag == "DELETE")
                {
                    string pQry = @"SELECT  IMAGE_PATH FROM ALBUM_CATEGORY  WHERE MP_SEAT_ID = @MP_SEAT_ID AND ALBUM_CAT_ID=@ALBUM_CAT_ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                                    new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                                    new SqlParameter("@ALBUM_CAT_ID", data["ALBUM_CAT_ID"]?.ToString())

                               }
                          )
                       );
                }

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudAlbumCategoryDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if (flag == "SAVE" || flag == "UPDATE" && (files != null && files.Count > 0) )
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        var file = files.First();
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".png" };
                        string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                        // Validate file extension
                        if (!allowedExt.Contains(ext))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        // Validate file size (max 2MB)
                        double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                        if (fileSizeInMB > 2)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"File '{file.FileName}' exceeds 2MB limit.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        // Prepare storage paths
                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "Albums");

                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        if (!Directory.Exists(finalFolder))
                        {
                            Directory.CreateDirectory(finalFolder);
                        }

                        string FileName = $"AlbumCover_{outObj.RetID}{ext}";
                        string relativePath = Path.Combine(baseFolder, FileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, FileName);
                        // ✅ If file already exists, delete it before saving
                        if (System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }

                        // ✅ Save the uploaded file to server
                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            //await file.CopyToAsync(stream); // file is IFormFile
                            file.CopyTo(stream); // sync version
                        }


                        string vQryUpdateStatus = $@"
                            {ApiHelper.GetSetContextInfoSql(userId)}

                           UPDATE ALBUM_CATEGORY 
                              SET IMAGE_NAME={SqlLiteral(FileName)},
                                  IMAGE_PATH={SqlLiteral(relativePath)},
                                  CUSER={SqlLiteral(userId)},
                                  CDATETIME= GETDATE()
                            WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                  AND ALBUM_CAT_ID={SqlLiteral(outObj.RetID.ToString())}";
                        
                        _core.ExecNonQuery(vQryUpdateStatus);

                    }
                    if (flag == "DELETE")
                    {
                        // Base folder
                        string baseFolderPath = _settings.BasePath;
                        

                        if (!string.IsNullOrEmpty(pImagePath))
                        {
                            // Build full file path
                            string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));
                            if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);
                                // ✅ Step 2: Check parent folder
                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                         Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true); // delete folder if empty
                                }
                            }
                        }

                    }
                }

                return outObj;

            }, nameof(CrudAlbumCategoryDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudAlbumDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAlbumDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                 string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string
                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                string? userId = pJWT_USERID.ToString();

                if (flag == "SAVE" || flag == "UPDATE")
                {
                    if (!(files != null && files.Count > 0))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Album file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files != null && files.Count > 0)
                    {
                        if (files.Count > 100)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of 100 files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".JPEG", ".png" };
                        foreach (var file in files)
                        {
                            string FileName = string.Empty;
                            string FilePath = string.Empty;
                            string ext = string.Empty;
                            if (file.Length > 0)
                            {
                                ext = Path.GetExtension(file.FileName).ToLower();
                                if (!allowedExt.Contains(ext))
                                {
                                    outObj.StatusCode = 500;
                                    outObj.Message = "Only JPG, PNG files are allowed.";
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                    return outObj;
                                }

                            }
                            var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                               data: data,
                               keys: filterKeys,
                               mpSeatId: pJWT_MP_SEAT_ID,
                               userId: pJWT_USERID,
                               includeRetId: true
                             );
                            DataTable dt = _core.ExecProcDt("ReactCrudAlbumDetails", paramList.ToArray());
                            SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                            if (outObj.StatusCode == 200)
                            {
                                try
                                {
                                    var storageRoot = _settings.BasePath;
                                    string baseFolder = string.Empty;
                                    baseFolder = $"image/MP_{pJWT_MP_SEAT_ID}/Albums";
                                    string finalFolder = Path.Combine(storageRoot, baseFolder);
                                    if (!Directory.Exists(finalFolder))
                                    {
                                        Directory.CreateDirectory(finalFolder);
                                    }
                                    if (!Directory.Exists(finalFolder))
                                    {
                                        Directory.CreateDirectory(finalFolder);
                                    }

                                    FileName = Path.GetFileName(file.FileName).Replace(" ", "_").Replace("(", "_").Replace(")", "").Replace("'", "");
                                    FilePath = Path.Combine(baseFolder, FileName);
                                    string FileFinalPath = Path.Combine(finalFolder, FileName);

                                    // ✅ If file already exists, delete it before saving
                                    if (System.IO.File.Exists(FileFinalPath))
                                    {
                                        System.IO.File.Delete(FileFinalPath);
                                    }

                                    // ✅ Save the uploaded file to server
                                    using (var stream = new FileStream(FileFinalPath, FileMode.Create))
                                    {
                                        //await file.CopyToAsync(stream); // file is IFormFile
                                        file.CopyTo(stream); // sync version
                                    }
                                    // Relative path for DB (use forward slashes)

                                    string relativePath = $"image/MP_{pJWT_MP_SEAT_ID}/Albums/{FileName}";

                                    string vQryUpdateStatus = $@"
                                                {ApiHelper.GetSetContextInfoSql(userId)}

                                            UPDATE ALBUM_DETAILS SET 
                                                   IMAGE={SqlLiteral(FileName)},
                                                   IMAGE_PATH={SqlLiteral(relativePath)},
                                                   CUSER={SqlLiteral(userId)},
                                                   CDATETIME=GETDATE()
                                            WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}
                                              AND ALBUM_DET_ID={SqlLiteral(outObj.RetID.ToString())}"; 
                                    _core.ExecNonQuery(vQryUpdateStatus);
                                }
                                catch(Exception Ex)
                                {
                                    string delQry = $@"
                                            {ApiHelper.GetSetContextInfoSql(userId)}                        
                                        DELETE FROM ALBUM_DETAILS 
                                        WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}
                                              AND ALBUM_DET_ID={SqlLiteral(outObj.RetID.ToString())}";
                                    _core.ExecNonQuery(delQry);
                                    outObj.StatusCode = 500;
                                    outObj.Message = "File upload failed. Record has been removed.-"+Ex.Message.ToString();
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                }
                            }
                            //
                        }

                    }
                }
                List<string> allPaths = new List<string>();
                if ( files.Count == 0  )
                {
                    
                    if (flag == "DELETE" || flag == "DELETE_IMAGE")
                    {

                        string deleteAlbumCatIds = data.ContainsKey("ALBUM_CAT_ID")
                         ? data["ALBUM_CAT_ID"]?.ToString() ?? outObj.RetID.ToString()
                          : outObj.RetID.ToString();

                        if (string.IsNullOrEmpty(deleteAlbumCatIds))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "No IDs provided for deletion.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        string deleteAlbumDetailIds = data.ContainsKey("ALBUM_DET_ID")
                             ? data["ALBUM_DET_ID"]?.ToString() ?? outObj.RetID.ToString()
                        : outObj.RetID.ToString();

                        if (string.IsNullOrEmpty(deleteAlbumDetailIds))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "No Album IDs  provided for deletion.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        // 1️⃣ Get files from MP_PROGRAMME

                        string pQry = $@"
                          SELECT IMAGE_PATH AS FILE_PATH FROM ALBUM_DETAILS 
                          WHERE MP_SEAT_ID = @MP_SEAT_ID AND ALBUM_CAT_ID IN ({deleteAlbumCatIds}) 
                          AND ALBUM_DET_ID IN ({deleteAlbumDetailIds}) ";

                        DataTable dtMAD = _core.ExecDtText(pQry,
                          new[]
                           {
                              new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                           }
                          );
                        // Combine both sets
                        allPaths = dtMAD.AsEnumerable()
                            .Select(r => r["FILE_PATH"]?.ToString())
                            .Where(p => !string.IsNullOrWhiteSpace(p))
                            .Distinct()
                            .ToList();


                       

                    }
                    // Step 2: Build SQL parameters (advanced dynamic approach)
                    var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                        data: data,
                        keys: filterKeys,
                        mpSeatId: pJWT_MP_SEAT_ID,
                        userId: pJWT_USERID,
                        includeRetId: true
                    );
                    DataTable dt = _core.ExecProcDt("ReactCrudAlbumDetails", paramList.ToArray());
                    SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                    if (outObj.StatusCode == 200)
                    {
                        if (data["FLAG"]?.ToString() == "DELETE" || data["FLAG"]?.ToString() == "DELETE_IMAGE")
                        {

                            string baseFolderPath = _settings.BasePath;
                            foreach (var pPath in allPaths)
                            {
                                string fullFilePath = Path.Combine(baseFolderPath, pPath.Replace("/", "\\"));
                                if (!DeletePhysicalFileWithMessage(pPath, out string err))
                                {
                                    outObj.StatusCode = 400;
                                    outObj.Message = $"Failed to delete file: {pPath}. Error: {err}";
                                    outObj.LoginStatus = pJWT_LOGIN_NAME;
                                    return outObj;
                                }
                            }

                          
                        }
                    }
                }
                return outObj;

            }, nameof(CrudAlbumDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetAllNameMobnoDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAllNameMobnoDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false
                );

                DataTable dt = _core.ExecProcDt("ReactAllNameMobno", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(GetAllNameMobnoDetails), out _, skipTokenCheck: false));
        }

       

        //[HttpPost("GetBirthdayDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetBirthdayDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactBirthdayDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetBirthdayDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetBirthdayDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetBirthdayDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactBirthdayDetails");

            }, nameof(GetBirthdayDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetAnniversaryDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetAnniversaryDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactAnniversaryDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetAnniversaryDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetAnniversaryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAnniversaryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactAnniversaryDetails");

            }, nameof(GetAnniversaryDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudAnniversaryBirthdayDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAnniversaryBirthdayDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                         string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                 var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
               

                string flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";


                string pPROFILE_IMAGE = string.Empty;
                string pPROFILE_PATH = string.Empty;
                if (files != null && files.Count > 0 && (flag == "DOB_UPDATE" || flag == "DOA_UPDATE"))
                {
                    var file = files.First();
                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png" };
                    string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                    
                    // Validate file extension
                    if (!allowedExt.Contains(ext))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    // Validate file size (max 2MB)
                    double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                    if (fileSizeInMB > 2)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = $"File '{file.FileName}' exceeds 2MB limit.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    // Prepare storage paths
                    string storageRoot = _settings.BasePath;
                    string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "BdayProfiles");
                    string voterNoSafe = data["VOTERNO"]?.ToString().Replace("/", "_") ?? "Unknown";

                    // Set profile image name based on flag
                    pPROFILE_IMAGE = flag == "DOB_UPDATE"
                        ? $"BirthdayProfile_{voterNoSafe}{ext}"
                        : $"AnniversaryProfile_{voterNoSafe}{ext}";

                    string finalFolder = Path.Combine(storageRoot, baseFolder);
                    if (!Directory.Exists(finalFolder))
                    {
                        Directory.CreateDirectory(finalFolder);
                    }

                    string fullPath = Path.Combine(finalFolder, pPROFILE_IMAGE);
                    string relativePath = Path.Combine(baseFolder, pPROFILE_IMAGE).Replace("\\", "/");
                    pPROFILE_PATH = relativePath;
                    // Delete existing file if present
                    if (System.IO.File.Exists(fullPath))
                    {
                        System.IO.File.Delete(fullPath);
                    }

                    // Save the uploaded file
                    using (var stream = new FileStream(fullPath, FileMode.Create))
                    {
                        file.CopyTo(stream);
                    }

                }

                string pImagePath = string.Empty;

                if (flag == "DOB_DELETE") {
                    pImagePath = data.ContainsKey("DOB_PROFILE_PATH") ? data["DOB_PROFILE_PATH"]?.ToString() ?? "" : "";
                    pPROFILE_PATH = pImagePath;

                    if (!string.IsNullOrEmpty(input))
                    {
                        var jObj = Newtonsoft.Json.Linq.JObject.Parse(input);
                        jObj.Remove("DOB_PROFILE_PATH");
                        input = jObj.ToString();
                    }

                }
                if (flag == "DOA_DELETE")
                {
                    pImagePath = data.ContainsKey("DOA_PROFILE_PATH") ? data["DOA_PROFILE_PATH"]?.ToString() ?? "" : "";
                    pPROFILE_PATH = pImagePath;

                    if (!string.IsNullOrEmpty(input))
                    {
                        var jObj = Newtonsoft.Json.Linq.JObject.Parse(input);
                        jObj.Remove("DOA_PROFILE_PATH");
                        input = jObj.ToString();
                    }

                }
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                data["PROFILE_IMAGE"] = pPROFILE_IMAGE;
                data["PROFILE_PATH"] = pPROFILE_PATH;
                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudAnniversaryBirthdayDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg,  outObj);
                if (outObj.StatusCode == 200)
                {
                    if ((flag == "DOB_DELETE" || flag == "DOA_DELETE") && !string.IsNullOrEmpty(pImagePath))
                    {
                        string baseFolderPath = _settings.BasePath;
                        string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));

                        if (System.IO.File.Exists(fullFilePath))
                        {
                            System.IO.File.Delete(fullFilePath);

                            string parentFolder = Path.GetDirectoryName(fullFilePath);
                            if (!string.IsNullOrEmpty(parentFolder) &&
                                Directory.Exists(parentFolder) &&
                                !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                            {
                                Directory.Delete(parentFolder, true);
                            }
                        }

                    }
                }
                return outObj;
            }, nameof(CrudAnniversaryBirthdayDetails), out _, skipTokenCheck: false));
        }

        //19082026
        //[HttpPost("GetSwechchmadMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetSwechchmadMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pTotalAmount = new SqlParameter("@pTotalAmount", SqlDbType.Decimal)
        //        {
        //            Precision = 18,
        //            Scale = 2,
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pTotalAmount);
        //        var pTotalAspectAmount = new SqlParameter("@pTotalAspectAmount", SqlDbType.Decimal)
        //        {
        //            Precision = 18,
        //            Scale = 2,
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pTotalAspectAmount);
        //        DataTable dt = _core.ExecProcDt("ReactSwechchmadMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        if (outObj.StatusCode ==200)
        //        {
        //            if (pTotalAmount.Value != DBNull.Value)
        //            {
        //                outObj.ExtraData["TotalAmount"] = Convert.ToDecimal(pTotalAmount.Value);
        //            }
        //            if (pTotalAspectAmount.Value != DBNull.Value)
        //            {
        //                outObj.ExtraData["TotalAspectAmount"] = Convert.ToDecimal(pTotalAspectAmount.Value);
        //            }
                 
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetSwechchmadMasterDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetSwechchmadMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSwechchmadMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactSwechchmadMasterDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "TotalAmount",
                             Type = SqlDbType.Decimal
                         },
                         new OutParamSpec
                         {
                             Name = "TotalAspectAmount",
                             Type = SqlDbType.Decimal
                         }
                      });

            }, nameof(GetSwechchmadMasterDetails), out _, skipTokenCheck: false));
        }

        //19082026
        [HttpPost("CrudSwechchmadMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudSwechchmadMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudSwechchmadMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId,  outObj);
                return outObj;
            }, nameof(CrudSwechchmadMasterDetails), out _, skipTokenCheck: false));
        }

        //19082026
        [HttpPost("CrudSwechchmadDocumentDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudSwechchmadDocumentDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                     string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                string userId = pJWT_USERID.ToString();

                if (flag == "SAVE" )
                {
                    if (files == null || files.Count == 0)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "PDF file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    if (files.Count > 1)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Only one PDF file can be uploaded.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    var file = files.First();
                    string ext = Path.GetExtension(file.FileName).ToLower();
                    if (ext != ".pdf")
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Only PDF files are allowed.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                }

                if (flag == "DELETE")
                {
                    string pQry = @"SELECT TOP 1 FILEPATH FROM SWECCHAMAD_DOCUMENTS  WHERE MP_SEAT_ID = @MP_SEAT_ID AND ID=@ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                       new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                       new SqlParameter("@ID", data["ID"]?.ToString())

                               }
                          )
                       );
                }

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudSwechchmadDocumentDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if (flag == "SAVE" || flag == "UPDATE")
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One file.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        if (files != null && files.Count == 1)
                        {

                            var file = files.First();
                            string ext = Path.GetExtension(file.FileName).ToLower();
                            // Double-check PDF only
                            if (ext != ".pdf")
                            {
                                outObj.StatusCode = 500;
                                outObj.Message = "Only PDF files are allowed.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }

                            string storageRoot = _settings.BasePath;
                            string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "SWECCHAMAD", data["PARENT_MAS_ID"].ToString());
                            string finalFolder = Path.Combine(storageRoot, baseFolder);
                            if (!Directory.Exists(finalFolder))
                            {
                                Directory.CreateDirectory(finalFolder);
                            }

                            string fileName = $"SW_{data["PARENT_MAS_ID"]}_{outObj.RetID}{ext}";
                            string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                            string fullPath = Path.Combine(finalFolder, fileName);

                            // ✅ If file already exists, delete it before saving
                            if (System.IO.File.Exists(fullPath))
                            {
                                System.IO.File.Delete(fullPath);
                            }
                            using (var stream = new FileStream(fullPath, FileMode.Create))
                            {
                                file.CopyTo(stream);
                            }

                            // Update DB safely
                            string updateQry = $@"
                                    {ApiHelper.GetSetContextInfoSql(userId)}

                                UPDATE SWECCHAMAD_DOCUMENTS SET 
                                      DOC_NAME ={SqlLiteral(fileName)},
                                      FILEPATH = {SqlLiteral(relativePath)},
                                        CUSER={SqlLiteral(userId)},
                                        CDATETIME=GETDATE()
                                WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                     AND ID={SqlLiteral(outObj.RetID.ToString())}";
                            _core.ExecNonQuery(updateQry);
                        }
                    }
                    if (flag == "DELETE" && !string.IsNullOrEmpty(pImagePath))
                    {
                        string baseFolderPath = _settings.BasePath;
                        string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));

                        if (System.IO.File.Exists(fullFilePath))
                        {
                            System.IO.File.Delete(fullFilePath);

                            string? parentFolder = Path.GetDirectoryName(fullFilePath);
                            if (!string.IsNullOrEmpty(parentFolder) &&
                                Directory.Exists(parentFolder) &&
                                !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                            {
                                Directory.Delete(parentFolder, true);
                            }
                        }

                    }
                }
                return outObj;
            }, nameof(CrudSwechchmadDocumentDetails), out _, skipTokenCheck: false));
        }

        //19082026
        //[HttpPost("GetSwechchmadDocumentDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetSwechchmadDocumentDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: false,
        //            includeWhere: false

        //        );

        //        DataTable dt = _core.ExecProcDt("ReactSwechchmadDocumentDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);
        //        return outObj;
        //    }, nameof(GetSwechchmadDocumentDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetSwechchmadDocumentDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSwechchmadDocumentDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalListWithoutPagination(input, "ReactSwechchmadDocumentDetails");

            }, nameof(GetSwechchmadDocumentDetails), out _, skipTokenCheck: false));
        }

        //19082026
        //[HttpPost("GetSwechchmadDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetSwechchmadDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pTotalAmount = new SqlParameter("@pTotalAmount", SqlDbType.Decimal)
        //        {
        //            Precision = 18,
        //            Scale = 2,
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pTotalAmount);
        //        var pTotalAspectAmount = new SqlParameter("@pTotalAspectAmount", SqlDbType.Decimal)
        //        {
        //            Precision = 18,
        //            Scale = 2,
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pTotalAspectAmount);
        //        DataSet ds = _core.ExecProcDs("ReactSwechchmadDetails", paramList.ToArray());
        //        DataTable dt = (ds != null && ds.Tables.Count > 0) ? ds.Tables[0] : new DataTable();
        //        // DataTable dt = _core.ExecProcDt("ReactSwechchmadDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        if (outObj.StatusCode == 200)
        //        {
        //            if (pTotalAmount.Value != DBNull.Value)
        //            {
        //                outObj.ExtraData["TotalAmount"] = Convert.ToDecimal(pTotalAmount.Value);
        //            }
        //            if (pTotalAspectAmount.Value != DBNull.Value)
        //            {
        //                outObj.ExtraData["TotalAspectAmount"] = Convert.ToDecimal(pTotalAspectAmount.Value);
        //            }

        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        // COLUMN LIST (Table 1)
        //        if (ds.Tables.Count > 1 && ds.Tables[1] != null && ds.Tables[1].Rows.Count > 0)
        //        {
        //            outObj.ExtraData["COLUMN_LIST"] =
        //               ds.Tables[1].Rows[0]["COLUMN_JSON"]?.ToString() ?? "[]";
        //        }

        //        return outObj;

        //    }, nameof(GetSwechchmadDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetSwechchmadDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSwechchmadDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactSwechchmadDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "TotalAmount",
                             Type = SqlDbType.Decimal
                         },
                         new OutParamSpec
                         {
                             Name = "TotalAspectAmount",
                             Type = SqlDbType.Decimal
                         }
                      });

            }, nameof(GetSwechchmadDetails), out _, skipTokenCheck: false));
        }

        //19082026
        [HttpPost("CrudSwechchmadDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudSwechchmadDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudSwechchmadDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;
            }, nameof(CrudSwechchmadDetails), out _, skipTokenCheck: false));
        }

        //19082026
        //[HttpPost("GetUddhesyaMasDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetUddhesyaMasDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactUddeshyaMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetUddhesyaMasDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetUddhesyaMasDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetUddhesyaMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactUddeshyaMasterDetails");

            }, nameof(GetUddhesyaMasDetails), out _, skipTokenCheck: false));
        }

        //19082026
        [HttpPost("CrudUddheshyaMasDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudUddheshyaMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudUddeshyaMasDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudUddheshyaMasDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetProfessionDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetProfessionDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactProfessionDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetProfessionDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetProfessionDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetProfessionDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactProfessionDetails");

            }, nameof(GetProfessionDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudProfessionDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudProfessionDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudProfessionDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudProfessionDetails), out _, skipTokenCheck: false));

        }


        [HttpPost("CrudPurposeMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudPurposeMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudPurposeMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudPurposeMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetPurposeMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetPurposeMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactPurposeMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetPurposeMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetPurposeMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetPurposeMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactPurposeMasterDetails");

            }, nameof(GetPurposeMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudLetterRecipientMaster")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudLetterRecipientMaster([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudLetterRecipientMaster", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudLetterRecipientMaster), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetLetterRecipientMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetLetterRecipientMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactLetterRecipientMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetLetterRecipientMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetLetterRecipientMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetLetterRecipientMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactLetterRecipientMasterDetails");

            }, nameof(GetLetterRecipientMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetDesignationMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetDesignationMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactDesignationDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetDesignationMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetDesignationMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDesignationMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactDesignationDetails");

            }, nameof(GetDesignationMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudDesignationMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudDesignationMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudDesignationMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudDesignationMasterDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("CrudDepartmentMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudDepartmentMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudDepartmentMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudDepartmentMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetDepartmentMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetDepartmentMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactDepartmentMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetDepartmentMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetDepartmentMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDepartmentMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactDepartmentMasterDetails");

            }, nameof(GetDepartmentMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetTrainMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetTrainMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactTrainMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;

        //    }, nameof(GetTrainMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetTrainMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetTrainMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactTrainMasterDetails");

            }, nameof(GetTrainMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudTrainMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudTrainMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudTrainMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudTrainMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetTrainClassMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetTrainClassMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize

        //        );

        //        DataTable dt = _core.ExecProcDt("ReactTrainClassMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);
        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }
        //        return outObj;
        //    }, nameof(GetTrainClassMasterDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetTrainClassMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetTrainClassMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactTrainClassMasterDetails");

            }, nameof(GetTrainClassMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudTrainClassMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudTrainClassMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudTrainClassMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudTrainClassMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetLanguageMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetLanguageMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize

        //        );

        //        DataTable dt = _core.ExecProcDt("ReactLanguageMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);
        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }
        //        return outObj;
        //    }, nameof(GetLanguageMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetLanguageMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetLanguageMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactLanguageMasterDetails");

            }, nameof(GetLanguageMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudLanguageMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudLanguageMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudLanguageMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudLanguageMasterDetails), out _, skipTokenCheck: false));

        }


        //[HttpPost("GetNewspaperMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetNewspaperMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize

        //        );

        //        DataTable dt = _core.ExecProcDt("ReactNewspaperMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);
        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }
        //        return outObj;
        //    }, nameof(GetNewspaperMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetNewspaperMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetNewspaperMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactNewspaperMasterDetails");

            }, nameof(GetNewspaperMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudNewspaperMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudNewspaperMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudNewspaperMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudNewspaperMasterDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("CrudNewsfeedDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudNewsfeedDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                string? userId = pJWT_USERID.ToString();

                if (flag == "SAVE")
                {
                    if (files == null || files.Count == 0)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "File is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files.Count > 1)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Only one file can be uploaded.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                }
                if (flag == "DELETE")
                {
                    string pQry = @"SELECT TOP 1 FILE_PATH FROM NEWS_FEED  WHERE MP_SEAT_ID = @MP_SEAT_ID AND NEWS_FEED_ID=@ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                               new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                               new SqlParameter("@ID", data["NEWS_FEED_ID"]?.ToString())

                               }
                          )
                       );

                }

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );
                DataTable dt = _core.ExecProcDt("ReactCrudNewsfeedDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if (flag == "SAVE" || flag == "UPDATE")
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One file.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        if (files != null && files.Count == 1)
                        {
                            var file = files.First();
                            string ext = Path.GetExtension(file.FileName).ToLower();
                            // ✅ Get file size in bytes
                            long fileSizeInBytes = file.Length;

                            // ✅ (Optional) Convert to KB or MB
                            double fileSizeInKB = fileSizeInBytes / 1024.0;
                            double fileSizeInMB = fileSizeInKB / 1024.0;
                            // ✅ Example: limit to 5 MB max
                            if (fileSizeInMB > 100)
                            {
                                outObj.StatusCode = 400;
                                outObj.Message = "File size exceeds the 100 MB limit.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }


                            string storageRoot = _settings.BasePath;
                            string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "NewsFeedGallery");
                            string finalFolder = Path.Combine(storageRoot, baseFolder);
                            if (!Directory.Exists(finalFolder))
                            {
                                Directory.CreateDirectory(finalFolder);
                            }
                            string fileName = $"NewsFeed_{outObj.RetID}{ext}";
                            string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                            string fullPath = Path.Combine(finalFolder, fileName);
                            // ✅ If file already exists, delete it before saving
                            if (System.IO.File.Exists(fullPath))
                            {
                                System.IO.File.Delete(fullPath);
                            }
                            using (var stream = new FileStream(fullPath, FileMode.Create))
                            {
                                file.CopyTo(stream);
                            }

                            string updateQry = $@"
                                    {ApiHelper.GetSetContextInfoSql(userId)}
                                UPDATE NEWS_FEED SET 
                                       NEWS_ATTACHMENTS = {SqlLiteral(fileName)}, 
                                        FILE_PATH = {SqlLiteral(relativePath)},
                                        NEWS_FILESIZE ={SqlLiteral(fileSizeInKB.ToString())},
                                        CUSER ={SqlLiteral(userId)},
                                        CDATETIME = GETDATE()
                                WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                      AND NEWS_FEED_ID={SqlLiteral(outObj.RetID.ToString())}"; 
                            _core.ExecNonQuery(updateQry);
                        }
                    }
                    if (flag == "DELETE" && !string.IsNullOrEmpty(pImagePath))
                    {
                        string baseFolderPath = _settings.BasePath;
                        string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));

                        if (System.IO.File.Exists(fullFilePath))
                        {
                            System.IO.File.Delete(fullFilePath);

                            string? parentFolder = Path.GetDirectoryName(fullFilePath);
                            if (!string.IsNullOrEmpty(parentFolder) &&
                                Directory.Exists(parentFolder) &&
                                !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                            {
                                Directory.Delete(parentFolder, true);
                            }
                        }

                    }

                }

                return outObj;
            }, nameof(CrudNewsfeedDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetNewsFeedDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetNewsFeedDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactNewsFeedDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetNewsFeedDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetNewsFeedDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetNewsFeedDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactNewsFeedDetails");

            }, nameof(GetNewsFeedDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudConstituencyDesignationMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstituencyDesignationMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstituencyDesignationMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudConstituencyDesignationMasterDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("GetConstituencyDesignationDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetConstituencyDesignationDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactConstituencyDesignationDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetConstituencyDesignationDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudConstituencyInchargeDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstituencyInchargeDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstituencyInchargeDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudConstituencyInchargeDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("CrudAssignBoothDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAssignBoothDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudAssignBoothDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudAssignBoothDetails), out _, skipTokenCheck: false));


        }

        [HttpPost("CrudConstituencyMasDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudConstituencyMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudConstituencyMasDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudConstituencyMasDetails), out _, skipTokenCheck: false));


        }

        //[HttpPost("GetAssemblyInchargeDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetAssemblyInchargeDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactAssemblyInchargeDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetAssemblyInchargeDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetAssemblyInchargeDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAssemblyInchargeDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactAssemblyInchargeDetails");

            }, nameof(GetAssemblyInchargeDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudAssemblyInchargeDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudAssemblyInchargeDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data); 

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudAssemblyInchargeDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudAssemblyInchargeDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetMandalMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetMandalMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pGrandTotalBooth = new SqlParameter("@pGrandTotalBooth", SqlDbType.Int)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pGrandTotalBooth);

        //        DataTable dt = _core.ExecProcDt("ReactMandalMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // Read @pTotalAmount output value safely
        //        if (pGrandTotalBooth.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["GRAND_TOTAL_BOOTHS"] = Convert.ToInt32(pGrandTotalBooth.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetMandalMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetMandalMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetMandalMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactMandalMasterDetails",
                    new List<OutParamSpec>
                       {
                           new OutParamSpec
                           {
                               Name = "GrandTotalBooth",
                               Type = SqlDbType.Int

                           }
                        }
                    );

            }, nameof(GetMandalMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetWardMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetWardMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pGrandTotalBooth = new SqlParameter("@pGrandTotalBooth", SqlDbType.Int)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pGrandTotalBooth);

        //        DataTable dt = _core.ExecProcDt("ReactWardMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // Read @pTotalAmount output value safely
        //        if (pGrandTotalBooth.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["GRAND_TOTAL_BOOTHS"] = Convert.ToInt32(pGrandTotalBooth.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetWardMasterDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetWardMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetWardMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactWardMasterDetails",
                    new List<OutParamSpec>
                       {
                           new OutParamSpec
                           {
                               Name = "GrandTotalBooth",
                               Type = SqlDbType.Int

                           }
                        }
                    );

            }, nameof(GetWardMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetShaktikendraMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetShaktikendraMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var pGrandTotalBooth = new SqlParameter("@pGrandTotalBooth", SqlDbType.Int)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pGrandTotalBooth);

        //        DataTable dt = _core.ExecProcDt("ReactShaktikendraMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // Read @pTotalAmount output value safely
        //        if (pGrandTotalBooth.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["GRAND_TOTAL_BOOTHS"] = Convert.ToInt32(pGrandTotalBooth.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetShaktikendraMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetShaktikendraMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetShaktikendraMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactShaktikendraMasterDetails",
                    new List<OutParamSpec>
                       {
                           new OutParamSpec
                           {
                               Name = "GrandTotalBooth",
                               Type = SqlDbType.Int

                           }
                        }
                    );

            }, nameof(GetShaktikendraMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetBoothMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetBoothMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactBoothMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

               
        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetBoothMasterDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetBoothMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetBoothMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactBoothMasterDetails");


            }, nameof(GetBoothMasterDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudBoothMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudBoothMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                return ExecuteUniversalCrudWithRetId(input, "ReactCrudBoothMasterDetails");

            }, nameof(CrudBoothMasterDetails), out _, skipTokenCheck: false));


        }

        [HttpPost("GetAllConstituencyWiseMasDetails")]
        //[CheckMenuAccess("VIEW")]
        public IActionResult GetAllConstituencyWiseMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, _, _) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeTotalCount: true,
                    includeWhere: true
                );

                DataTable dt = _core.ExecProcDt("ReactAllConstituencyWiseMasDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                return outObj;
            }, nameof(GetAllConstituencyWiseMasDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetMpProgrammeDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetMpProgrammeDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        //DataTable dt = _core.ExecProcDt("ReactMpProgrammeDetails", paramList.ToArray());
        //        //ApiHelper.SetDataTableListOutput(dt, outObj);

        //        DataSet ds = _core.ExecProcDs("ReactMpProgrammeDetails", paramList.ToArray());
        //        DataTable dt = (ds != null && ds.Tables.Count > 0) ? ds.Tables[0] : new DataTable();
        //        ApiHelper.SetDataTableListOutput(dt, outObj); //ds.Tables[0]

        //        //SetOutput(pStatus, pMsg, outObj);

        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        // COLUMN LIST (Table 1)
        //        if (ds.Tables.Count > 1 && ds.Tables[1] != null && ds.Tables[1].Rows.Count > 0)
        //        {
        //            outObj.ExtraData["COLUMN_LIST"] =
        //               ds.Tables[1].Rows[0]["COLUMN_JSON"]?.ToString() ?? "[]";
        //        }

        //        return outObj;
        //    }, nameof(GetMpProgrammeDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetMpProgrammeDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetMpProgrammeDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactMpProgrammeDetails");

            }, nameof(GetMpProgrammeDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetAcBoothWiseConstituencyDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAcBoothWiseConstituencyDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false
                );


                DataTable dt = _core.ExecProcDt("ReactAcBoothWiseConstituencyDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);


                return outObj;
            }, nameof(GetAcBoothWiseConstituencyDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudMpProgrammeDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudMpProgrammeDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string ext = string.Empty;
                string flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                // ---------------------- FILE VALIDATION (SAVE / UPDATE) ----------------------
                if (files != null  && files.Count > 0 &&  (flag == "SAVE" || flag == "UPDATE"))
                {
                    if (files.Count > 1)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "Only one file can be uploaded.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    var file = files.First();
                    string[] allowedExt = new[] { ".jpg", ".png", ".JPG", ".PNG", ".mp4", ".MP4", ".jpeg", ".JPEG",".pdf", ".PDF" };
                    ext = Path.GetExtension(file.FileName).ToLower();
                    if (!allowedExt.Contains(ext))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Only JPG, PNG,PDF and MP4 files are allowed.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                    // ✅ Example: limit to 5 MB max
                    if (fileSizeInMB > 100)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "File size exceeds the 100 MB limit.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                }
                List<string> allPaths = new List<string>();
                if (flag == "DELETE")
                {
                    string deleteIds = data.ContainsKey("MP_PROG_ID")
                         ? data["MP_PROG_ID"]?.ToString() ?? outObj.RetID.ToString()
                    : outObj.RetID.ToString();

                    if (string.IsNullOrEmpty(deleteIds))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "No IDs provided for deletion.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    // 1️⃣ Get files from MP_PROGRAMME

                    string pQry = $@"
                            SELECT FILE_PATH FROM MP_PROGRAMME 
                            WHERE MP_SEAT_ID = @MP_SEAT_ID AND MP_PROG_ID IN ({deleteIds})"; ;
                    // Get old MEDIA_DATE from DB (before update)
                    DataTable dtProgramme = _core.ExecDtText(pQry,
                       new[]
                        {
                           new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                        }
                     );

                    // 2️⃣ Get files from DOC_MAS
                    string qDoc = $@"
                          SELECT DOC_PATH FROM DOC_MAS  
                          WHERE MP_SEAT_ID = @MP_SEAT_ID 
                            AND REFERENCE_ID IN ({deleteIds}) 
                            AND MODULE_NM = 'EVENT'";

                    DataTable dtDocs = _core.ExecDtText(qDoc,
                        new[]
                         {
                                  new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                         }
                    );

                    // Combine both sets
                    allPaths = dtProgramme.AsEnumerable()
                        .Select(r => r["FILE_PATH"]?.ToString())
                        .Concat(dtDocs.AsEnumerable().Select(r => r["DOC_PATH"]?.ToString()))
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(P => P!) // Suppress nullability, safe after Where
                        .Distinct()
                        .ToList();


                }
               

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudMpProgrammeDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                // ---------------------- ON SUCCESS ----------------------
                if (outObj.StatusCode == 200)
                {
                    string baseFolderPath = _settings.BasePath;
                    if (files != null && files.Count > 0 && (flag == "SAVE" || flag == "UPDATE"))
                    {
                        var file = files.First();
                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "MpAttachedFiles");
                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        if (!Directory.Exists(finalFolder))
                        {
                            Directory.CreateDirectory(finalFolder);
                        }
                        string fileName = $"MPPROG_{outObj.RetID}{ext}";
                        string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, fileName);
                        // ✅ If file already exists, delete it before saving
                        if (System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }
                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            file.CopyTo(stream);
                        }

                        string userId = pJWT_USERID.ToString();

                        string updateQry = $@"
                                {ApiHelper.GetSetContextInfoSql(userId)}
    
                             UPDATE MP_PROGRAMME SET 
                                    PROG_DOCUMENT ={SqlLiteral(fileName)},
                                    FILE_PATH = {SqlLiteral(relativePath)},
                                    CUSER = {SqlLiteral(userId)},
                                    CDATETIME = GETDATE()
                              WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                     AND MP_PROG_ID={SqlLiteral(outObj.RetID.ToString())} ";
                        _core.ExecNonQuery(updateQry);
                        
                    }
                    if (flag == "DELETE")
                    {
                        
                        foreach (var pPath in allPaths)
                        {
                            string fullFilePath    = Path.Combine(baseFolderPath, pPath.Replace("/", "\\"));
                            try
                            {
                                if (System.IO.File.Exists(fullFilePath))
                                {
                                    System.IO.File.Delete(fullFilePath);
                                    string? parentFolder = Path.GetDirectoryName(fullFilePath!);

                                    if (!string.IsNullOrEmpty(parentFolder) &&
                                        Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                    {
                                        Directory.Delete(parentFolder, true);
                                    }
                                }
                            }
                            catch(Exception Ex)
                            {
                                outObj.StatusCode = 400;
                                outObj.Message = $"Failed to delete file: {fullFilePath}, Error: {Ex.Message}";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }
                        }

                    }

                }

                return outObj;
            }, nameof(CrudMpProgrammeDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudDocumentMasDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudDocumentMasDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string ext = string.Empty;
                string flag = data.GetValueOrDefault("FLAG")?.ToString()?.ToUpper() ?? "";
                string moduleNm = data.GetValueOrDefault("MODULE_NM")?.ToString() ?? "";
                string referenceId = data.GetValueOrDefault("REFERENCE_ID")?.ToString() ?? "";
                string baseFolderPath = _settings.BasePath;
                // ---------------------- FILE VALIDATION (SAVE / UPDATE) ----------------------
                if ( (flag == "SAVE" || flag == "UPDATE"))
                {
                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf", ".docx" };
                    if (files == null && flag == "SAVE")
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "Please upload a file. Allowed: JPG, PNG, PDF, DOCX.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files != null && files.Count > 0)
                    {
                        foreach (var file in files)
                        {
                            ext = Path.GetExtension(file.FileName).ToLower();
                            if (!allowedExt.Contains(ext))
                            {
                                outObj.StatusCode = 400;
                                outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG, PDF, DOCX.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }

                            double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                            if (fileSizeInMB > 100)
                            {
                                outObj.StatusCode = 400;
                                outObj.Message = $"File '{file.FileName}' exceeds 100MB limit.";
                                outObj.LoginStatus = pJWT_LOGIN_NAME;
                                return outObj;
                            }
                        }
                    }
                    
                }
                // ----------------------------------------------------------------
                // 📌 CASE 1: MULTIPLE SAVE (DB CALL FOR EACH FILE)
                // ----------------------------------------------------------------
                if (flag == "SAVE" && files != null && files.Count > 0)
                {

                    foreach (var file in files)
                    {
                        var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                          data: data,
                          keys: filterKeys,
                          mpSeatId: pJWT_MP_SEAT_ID,
                          userId: pJWT_USERID,
                          includeRetId: true
                         );
                        DataTable dt = _core.ExecProcDt("ReactCrudDocumentMasDetails", paramList.ToArray());
                        SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                        if (outObj.StatusCode == 200)
                        {
                           
                            // Get current max sequence
                            string pQry = @"SELECT DISTINCT SEQNO FROM DOC_MAS WHERE MP_SEAT_ID = @MP_SEAT_ID AND REFERENCE_ID=@REFERENCE_ID AND MODULE_NM=@MODULE_NM AND ID=@ID";

                            string? seqNo = Convert.ToString(
                               _core.ExecScalarText(
                                    pQry,
                                     new[] {
                                       new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID) ,
                                       new SqlParameter("@ID", outObj.RetID),
                                       new SqlParameter("@REFERENCE_ID", referenceId),
                                       new SqlParameter("@MODULE_NM", moduleNm)

                                     }
                                )
                             );

                            ext = Path.GetExtension(file.FileName).ToLower();
                            string fileName = $"{pJWT_MP_SEAT_ID}_{referenceId}_{seqNo}{ext}";
                            
                            string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", moduleNm, referenceId, fileName).Replace("\\", "/");
                            string finalFolder = Path.Combine(baseFolderPath, baseFolder);
                            if (!Directory.Exists(finalFolder))
                            {
                                Directory.CreateDirectory(finalFolder);
                            }
                            string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                            string fullPath = Path.Combine(finalFolder, fileName);
                            // ✅ If file already exists, delete it before saving
                            if (System.IO.File.Exists(fullPath))
                            {
                                System.IO.File.Delete(fullPath);
                            }
                            using (var stream = new FileStream(fullPath, FileMode.Create))
                            {
                                file.CopyTo(stream);
                            }
                            string userId = pJWT_USERID.ToString();
                            string updateQry = $@"
                                    {ApiHelper.GetSetContextInfoSql(userId)}
                               UPDATE DOC_MAS SET 
                                     DOC_NAME = {SqlLiteral(fileName)},
                                     DOC_PATH = {SqlLiteral(relativePath)},
                                     CUSER = {SqlLiteral(userId)},
                                     CDATETIME = GETDATE()
                                WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                      AND ID={SqlLiteral(outObj.RetID.ToString())}";
                            _core.ExecNonQuery(updateQry);


                        }    
                    }
                    return outObj;

                }
                // ----------------------------------------------------------------
                // 📌 CASE 2: SINGLE UPDATE OR DELETE (DB CALL ONCE)
                // ----------------------------------------------------------------
                string? pDeleteImagePath = string.Empty;
                if (flag == "DELETE")
                {
                    string pDeleteQry = @"SELECT TOP 1 DOC_PATH FROM DOC_MAS  WHERE MP_SEAT_ID = @MP_SEAT_ID AND ID=@ID";
                    // Get old MEDIA_DATE from DB (before update)
                     pDeleteImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pDeleteQry,
                               new[] {
                                     new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                                     new SqlParameter("@ID", data["ID"]?.ToString())

                               }
                       )
                    );
                }


                var (paramList2, pStatus2, pMsg2, pRetId2) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                 );
                DataTable dt2 = _core.ExecProcDt("ReactCrudDocumentMasDetails", paramList2.ToArray());
                SetOutputParamsWithRetId(pStatus2, pMsg2, pRetId2, outObj);
                if (outObj.StatusCode == 200  )
                {
                    if (flag == "UPDATE" && files?.Count > 0)
                    {
                        string folderPath = Path.Combine(baseFolderPath, "image", $"MP_{pJWT_MP_SEAT_ID}", moduleNm, referenceId);
                        Directory.CreateDirectory(folderPath);
                        // Get current max sequenc

                        // Get OTP_SMS_STATUS from DB
                        string pQry = @"SELECT DISTINCT SEQNO FROM DOC_MAS WHERE MP_SEAT_ID = @MP_SEAT_ID AND REFERENCE_ID=@REFERENCE_ID AND MODULE_NM=@MODULE_NM AND ID=@ID";

                        string? seqNo = Convert.ToString(
                           _core.ExecScalarText(
                                pQry,
                                 new[] {
                                       new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID) ,
                                       new SqlParameter("@ID", outObj.RetID),
                                       new SqlParameter("@REFERENCE_ID", referenceId),
                                       new SqlParameter("@MODULE_NM", moduleNm)

                                 }
                            )
                         );
                        var file = files.First();
                        ext = Path.GetExtension(file.FileName).ToLower();
                        string fileName = $"{pJWT_MP_SEAT_ID}_{referenceId}_{seqNo}{ext}";
                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", moduleNm, referenceId, fileName).Replace("\\", "/");
                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        if (!Directory.Exists(finalFolder))
                        {
                            Directory.CreateDirectory(finalFolder);
                        }
                        string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, fileName);
                        // ✅ If file already exists, delete it before saving
                        if (System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }
                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            file.CopyTo(stream);
                        }

                        //string updateQry = $"UPDATE DOC_MAS SET DOC_NAME = '" + fileName + "', DOC_PATH = '" + relativePath + "' WHERE MP_SEAT_ID='" + pJWT_MP_SEAT_ID + "' AND ID='" + outObj.RetID + "' ";
                        string userId = pJWT_USERID.ToString();
                        string updateQry = $@"
                                    {ApiHelper.GetSetContextInfoSql(userId)}
                               UPDATE DOC_MAS SET 
                                     DOC_NAME = {SqlLiteral(fileName)},
                                     DOC_PATH = {SqlLiteral(relativePath)},
                                     CUSER = {SqlLiteral(userId)},
                                     CDATETIME = GETDATE()
                                WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                      AND ID={SqlLiteral(outObj.RetID.ToString())}";
                        _core.ExecNonQuery(updateQry);
                    }
                    if (flag == "DELETE")
                    {
                       

                        if (!string.IsNullOrEmpty(pDeleteImagePath))
                        {
                            string baseFolderPath1 = _settings.BasePath;
                            string fullFilePath = Path.Combine(baseFolderPath1, pDeleteImagePath.Replace("/", "\\"));
                            if (System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);

                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrEmpty(parentFolder) &&
                                    Directory.Exists(parentFolder) &&
                                    !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true);
                                }
                            }
                        }


                    }
                }
                return outObj;
            }, nameof(CrudDocumentMasDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetDocumentMasDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetDocumentMasDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactDocumentMasDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetDocumentMasDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetDocumentMasDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDocumentMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactDocumentMasDetails");

            }, nameof(GetDocumentMasDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("GetEventCalendarMobileList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetEventCalendarMobileList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false
                   
                );

                DataTable dt = _core.ExecProcDt("ReactEventCalendarMobileList", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                return outObj;
            }, nameof(GetEventCalendarMobileList), out _, skipTokenCheck: false));
        }


        [HttpPost("GetEventCategoryMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetEventCategoryMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactEventCategoryMasterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetEventCategoryMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudEventCategoryMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudEventCategoryMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudEventCategoryMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudEventCategoryMasterDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetEventLetterFormatDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetEventLetterFormatDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactEventLetterFormatDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetEventLetterFormatDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetEventLetterFormatDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetEventLetterFormatDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactEventLetterFormatDetails");

            }, nameof(GetEventLetterFormatDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("CrudEventLetterFormats")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudEventLetterFormats([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudEventLetterFormats", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudEventLetterFormats), out _, skipTokenCheck: false));

        }


        [HttpPost("CrudPrintLetterFormatDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudPrintLetterFormatDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudPrintLetterFormatDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudPrintLetterFormatDetails), out _, skipTokenCheck: false));

        }

        [HttpPost("CrudNotesheetLetterFormatDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudNotesheetLetterFormatDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudNotesheetLetterFormatDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudNotesheetLetterFormatDetails), out _, skipTokenCheck: false));

        }


        [HttpPost("CrudContactBook")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudContactBook([FromForm] string input, [FromForm] List<IFormFile> files, [FromForm] string? CONTACT_WEBCAM_FILE = null)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                    string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                );

                var data = ApiHelper.ToObjectDictionary(rawData);
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                string flag = data.TryGetValue("FLAG", out var flagObj)
                    ? Convert.ToString(flagObj) ?? string.Empty
                    : string.Empty;

                string tableType = data.TryGetValue("TABLE_TYPE", out var tableObj)
                    ? Convert.ToString(tableObj) ?? string.Empty
                    : string.Empty;

                string voterNo = data.TryGetValue("VOTER_NO", out var voterObj)
                    ? Convert.ToString(voterObj) ?? string.Empty
                    : string.Empty;

                flag = flag.Trim().ToUpperInvariant();
                tableType = tableType.Trim().ToUpperInvariant();


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                var fileNameParam = new SqlParameter(
                   "@pFILE_NAME", SqlDbType.NVarChar, -1)
                {
                    Direction = ParameterDirection.Output
                };

                var filePathParam = new SqlParameter(
                    "@pFILE_PATH", SqlDbType.NVarChar, -1)
                {
                    Direction = ParameterDirection.Output
                };

                paramList.Add(fileNameParam);
                paramList.Add(filePathParam);

                DataTable dt = _core.ExecProcDt("ReactCrudContactBook", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);

                outObj.LoginStatus = pJWT_LOGIN_NAME;

                if (outObj.StatusCode != 200)
                    return outObj;

                string storageRoot = Path.GetFullPath(_settings.BasePath);

                string storedFileName = fileNameParam.Value == DBNull.Value
                    ? string.Empty
                    : Convert.ToString(fileNameParam.Value) ?? string.Empty;

                string storedPath = filePathParam.Value == DBNull.Value
                    ? string.Empty
                    : Convert.ToString(filePathParam.Value) ?? string.Empty;

                bool hasUploadedFile = files?.Any() == true;
                bool hasWebcamImage =
                    !string.IsNullOrWhiteSpace(CONTACT_WEBCAM_FILE);

                // ----------------------------------------------------
                // SAVE / UPDATE: image handling
                // ----------------------------------------------------
                if (flag is "SAVE" or "UPDATE")
                {
                    if (!hasUploadedFile && !hasWebcamImage)
                        return outObj;

                    if (hasUploadedFile && hasWebcamImage)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message =
                            "Upload either a  file or a webcam image, not both.";
                        return outObj;
                    }

                    if (string.IsNullOrWhiteSpace(storedFileName) ||
                        string.IsNullOrWhiteSpace(storedPath))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message =
                            "The stored procedure did not return the required file name or path.";
                        return outObj;
                    }

                    string fileName = Path.GetFileName(storedFileName);

                    if (string.IsNullOrWhiteSpace(fileName))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "Invalid file name.";
                        return outObj;
                    }

                    byte[] imageBytes;
                    string extension;

                    const int maxFileSize = 2 * 1024 * 1024; // 2 MB

                    if (hasUploadedFile)
                    {
                        var file = files!.First();

                        if (file.Length == 0)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "The uploaded file is empty.";
                            return outObj;
                        }

                         extension = Path.GetExtension(file.FileName).ToLowerInvariant();


                        if (extension != ".png" &&
                            extension != ".jpg" &&
                            extension != ".jpeg")
                        {
                            outObj.StatusCode = 400;
                            outObj.Message =
                                "Only PNG, JPG, and JPEG files are allowed.";
                            return outObj;
                        }



                        if (!new[] { ".png", ".jpg", ".jpeg" }.Contains(
                          extension,
                          StringComparer.OrdinalIgnoreCase))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "Only PNG, JPG, and JPEG files are allowed.";
                            return outObj;
                        }

                        fileName = $"{fileName}{extension}";

                        if (file.Length > maxFileSize)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "Maximum file size is 2 MB.";
                            return outObj;
                        }

                        using var memoryStream = new MemoryStream();
                         file.CopyTo(memoryStream);
                         //file.CopyToAsync(memoryStream);
                        imageBytes = memoryStream.ToArray();
                    }
                    else
                    {
                        // Webcam image is expected to be PNG.
                        extension = ".png";
                        try
                        {
                               imageBytes = DecodePngDataUrl(
                                CONTACT_WEBCAM_FILE!);
                        }
                        catch (FormatException)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "Invalid webcam image data.";
                            return outObj;
                        }

                        if (imageBytes.Length == 0 ||
                          imageBytes.Length > maxFileSize)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message =
                                "Webcam image must be between 1 byte and 2 MB.";
                            return outObj;
                        }
                    }

                    // Append the extension before constructing the physical path.
                    // Avoid duplicating it when the stored filename already has it.
                    if (!fileName.EndsWith(
                            extension,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        fileName += extension;
                    }

                    // Resolve the storage folder safely.
                    string targetFolder = GetSafeStoragePath(
                        storageRoot,
                        storedPath);

                    Directory.CreateDirectory(targetFolder);

                    // Physical path now includes the file extension.
                    string fullPath = GetSafeStoragePath(
                        targetFolder,
                        fileName);

                    // Relative path saved in the database.
                    string relativePath = Path.Combine(
                        storedPath,
                        fileName
                    ).Replace("\\", "/");

                    // Create a temporary file in the same folder.
                    string tempPath = Path.Combine(
                        targetFolder,
                        Guid.NewGuid().ToString("N") + ".tmp");

                    string? backupPath = null;
                    bool newFileInstalled = false;

                    try
                    {
                        // Write to a temporary file first.
                        System.IO.File.WriteAllBytes(tempPath, imageBytes);

                        // Keep the old image available for rollback.
                        if (System.IO.File.Exists(fullPath))
                        {
                            backupPath = Path.Combine(
                                targetFolder,
                                Guid.NewGuid().ToString("N") + ".bak");

                            System.IO.File.Move(fullPath, backupPath);
                        }

                        System.IO.File.Move(tempPath, fullPath);
                        newFileInstalled = true;

                       
                        string userId = pJWT_USERID.ToString();
                        // NOTE: This uses your existing string-only API.
                        // Prefer parameterized SQL through your data-access layer.
                        string updateContactSql = $@"
                             {ApiHelper.GetSetContextInfoSql(userId)}

                            UPDATE CONTACT_BOOK SET 
                              FILE_NAME={SqlLiteral(fileName)}, 
                              FILE_PATH={SqlLiteral(relativePath)}, 
                              CUSER={SqlLiteral(userId)}, 
                              CDATETIME=GETDATE() 
                            WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}
                            AND CONT_VTR_NO={SqlLiteral(outObj.RetID.ToString())}";

                        
                        _core.ExecNonQuery(updateContactSql);

                        if (tableType == "VOTERLIST" &&
                            !string.IsNullOrWhiteSpace(voterNo))
                        {
                            string updateVoterSql = $@"
                                {ApiHelper.GetSetContextInfoSql(userId)}

                                UPDATE VOTERLIST SET
                                   VTR_FILE_NAME={SqlLiteral(fileName)}, 
                                   VTR_FILE_PATH={SqlLiteral(relativePath)}
                                WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                AND VOTERNO={SqlLiteral(voterNo)}";

                            _core.ExecNonQuery(updateVoterSql);
                        }

                        // Delete the backup only after the database updates succeed.
                        if (backupPath != null &&
                            System.IO.File.Exists(backupPath))
                        {
                            System.IO.File.Delete(backupPath);
                        }
                    }
                    catch
                    {
                        // Remove the new file and restore the old one on failure.
                        if (newFileInstalled &&
                            System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }

                        if (backupPath != null &&
                            System.IO.File.Exists(backupPath))
                        {
                            System.IO.File.Move(backupPath, fullPath);
                        }

                        throw;
                    }
                    finally
                    {
                        if (System.IO.File.Exists(tempPath))
                            System.IO.File.Delete(tempPath);
                    }

                }
                // ----------------------------------------------------
                // DELETE / DELETE_IMAGE: remove physical image
                // ----------------------------------------------------
                if (flag is "DELETE" or "DELETE_IMAGE")
                {
                    if (string.IsNullOrWhiteSpace(storedPath))
                        return outObj;

                    // For delete operations, FILE_PATH may be the full
                    // relative file path or the relative folder path.
                    string deletePath;

                    if (Path.HasExtension(storedPath))
                    {
                        deletePath = GetSafeStoragePath(
                            storageRoot, storedPath);
                    }
                    else if (!string.IsNullOrWhiteSpace(storedFileName))
                    {
                        deletePath = GetSafeStoragePath(
                            GetSafeStoragePath(storageRoot, storedPath),
                            Path.GetFileName(storedFileName));
                    }
                    else
                    {
                        return outObj;
                    }

                    if (System.IO.File.Exists(deletePath))
                    {
                        System.IO.File.Delete(deletePath);
                    }
                }
                return outObj;

            }, nameof(CrudContactBook), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetContactBookDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetContactBookDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactContactBookDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetContactBookDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetContactBookDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetContactBookDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactContactBookDetails");

            }, nameof(GetContactBookDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetLetterTemplateDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetLetterTemplateDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

               
                DataTable dt = _core.ExecProcDt("ReactLetterTemplateDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);


                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetLetterTemplateDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetVisitorOutwardDocumentDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVisitorOutwardDocumentDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var OUTWARD_IS_DISABLE = new SqlParameter("@pOUTWARD_IS_DISABLE", SqlDbType.Bit)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(OUTWARD_IS_DISABLE);

        //        DataTable dt = _core.ExecProcDt("ReactVisitorOutwardDocumentDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);


        //        // Read @pTotalAmount output value safely
        //        if (OUTWARD_IS_DISABLE.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["OUTWARD_IS_DISABLE"] = Convert.ToBoolean(OUTWARD_IS_DISABLE.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetVisitorOutwardDocumentDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetVisitorOutwardDocumentDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorOutwardDocumentDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactVisitorOutwardDocumentDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "OUTWARD_IS_DISABLE",
                             Type = SqlDbType.Bit
                         }
                      });

            }, nameof(GetVisitorOutwardDocumentDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVisitorOutwardDocumentDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorOutwardDocumentDetails([FromForm] string input, [FromForm] List<IFormFile> files)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                string pNOTE_SHEET = data.ContainsKey("NOTE_SHEET") ? data["NOTE_SHEET"]?.ToString() ?? "" : "";

                if (flag == "SAVE")
                {
                    if(files.Any() == false && string.IsNullOrEmpty(pNOTE_SHEET))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "Outward file is required.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    if (files.Any() == true)
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        var file = files.First();
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf", ".docx", ".mp4", ".mp3" };
                        string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                        // Validate file extension
                        if (!allowedExt.Contains(ext))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG,PDF,DOCX,MP4 AND MP3";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        // Validate file size (max 2MB)
                        double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                        if (fileSizeInMB > 100)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"File '{file.FileName}' exceeds 100 MB limit.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                    }
                    
                }
                if (flag == "DELETE" || flag == "DELETE_IMAGE")
                {
                    string pQry = @"SELECT  VIS_OUTWARD_DOC_PATH FROM VISITOR_OUTWARD_DETAILS  WHERE MP_SEAT_ID = @MP_SEAT_ID AND VIS_OUT_MAS_ID=@VIS_OUT_MAS_ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                            new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                            new SqlParameter("@VIS_OUT_MAS_ID", data["VIS_OUT_MAS_ID"]?.ToString())

                               }
                          )
                       );
                }
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorOutwardDocumentDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if ((flag == "SAVE" || flag == "UPDATE") && (files != null && files.Count > 0) && files.Any() == true)
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        var file = files.First();
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf", ".docx", ".mp4", ".mp3" };
                        string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                        // Validate file extension
                        if (!allowedExt.Contains(ext))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG,PDF,DOCX,MP4 AND MP3";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        // Validate file size (max 2MB)
                        double fileSizeInMB = file.Length / 1024.0 / 1024.0;
                        if (fileSizeInMB > 100)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"File '{file.FileName}' exceeds 100MB limit.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        // Prepare storage paths
                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "VIS_OUTWARD_DOCUMENT");

                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        if (!Directory.Exists(finalFolder))
                        {
                            Directory.CreateDirectory(finalFolder);
                        }

                        string FileName = $"OutWard_{outObj.RetID}{ext}";
                        string relativePath = Path.Combine(baseFolder, FileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, FileName);
                        // ✅ If file already exists, delete it before saving
                        if (System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }

                        // ✅ Save the uploaded file to server
                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            //await file.CopyToAsync(stream); // file is IFormFile
                            file.CopyTo(stream); // sync version
                        }

                        string? userId = pJWT_USERID.ToString();
                        string vQryUpdateStatus = $@"
                                {ApiHelper.GetSetContextInfoSql(userId)};

                            UPDATE VISITOR_OUTWARD_DETAILS 
                                  SET VIS_OUTWARD_DOC={SqlLiteral(FileName)},
                                      VIS_OUTWARD_DOC_PATH={SqlLiteral(relativePath)},
                                      OUTWARD_CUSER={SqlLiteral(userId)},
                                      OUTWARD_CDATETIME=GETDATE()
                            WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())}  
                                 AND VIS_OUT_MAS_ID={SqlLiteral(outObj.RetID.ToString())}";

                        _core.ExecNonQuery(vQryUpdateStatus);
                    }
                    if (flag == "DELETE" || flag == "DELETE_IMAGE")
                    {
                        // Base folder
                        string baseFolderPath = _settings.BasePath;
                        if (!string.IsNullOrEmpty(pImagePath))
                        {
                            // Build full file path
                            string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));
                            if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);
                                // ✅ Step 2: Check parent folder
                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                         Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true); // delete folder if empty
                                }
                            }
                        }

                    }
                }

                return outObj;

            }, nameof(CrudVisitorOutwardDocumentDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetVisitorWorkStatusDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVisitorWorkStatusDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        var WORK_IS_DISABLE = new SqlParameter("@pWORK_IS_DISABLE", SqlDbType.Bit)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(WORK_IS_DISABLE);

        //        DataTable dt = _core.ExecProcDt("ReactVisitorWorkStatusDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);


        //        // Read @pTotalAmount output value safely
        //        if (WORK_IS_DISABLE.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["WORK_IS_DISABLE"] = Convert.ToBoolean(WORK_IS_DISABLE.Value);
        //        }

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetVisitorWorkStatusDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetVisitorWorkStatusDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorWorkStatusDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactVisitorWorkStatusDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "WORK_IS_DISABLE",
                             Type = SqlDbType.Bit
                         }
                      });

            }, nameof(GetVisitorWorkStatusDetails), out _, skipTokenCheck: false));
        }



        [HttpPost("CrudVisitorWorkStatusDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorWorkStatusDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorWorkStatusDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
               

                return outObj;

            }, nameof(CrudVisitorWorkStatusDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetDistrictMasDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetDistrictMasDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );


        //        DataTable dt = _core.ExecProcDt("ReactDistrictMasDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetDistrictMasDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetDistrictMasDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDistrictMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() => { 

                return ExecuteUniversalList(input, "ReactDistrictMasDetails");


            }, nameof(GetDistrictMasDetails), out _, skipTokenCheck: false));
        }



        [HttpPost("CrudDistrictMasDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult CrudDistrictMasDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudDistrictMasDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);


                return outObj;

            }, nameof(CrudDistrictMasDetails), out _, skipTokenCheck: false));
        }


        [HttpPost("GetSearchContactVoterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSearchContactVoterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );


                DataTable dt = _core.ExecProcDt("ReactSearchContactVoterList", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetSearchContactVoterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetandAppendContactdetailstoVisitor")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetandAppendContactdetailstoVisitor([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeTotalCount: false,
                    includeWhere: false
                );


                DataTable dt = _core.ExecProcDt("ReactAppendDetailsToVisitor", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);


                return outObj;
            }, nameof(GetandAppendContactdetailstoVisitor), out _, skipTokenCheck: false));
        }

        /*[HttpPost("CrudVoterContactDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVoterContactDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVoterContactDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudVoterContactDetails), out _, skipTokenCheck: false));

        }*/

        [HttpPost("CrudVoterContactDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVoterContactDetails([FromForm] string input, [FromForm] List<IFormFile> files, [FromForm] string? CONTACT_WEBCAM_FILE = null)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                   string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

               );

                var data = ApiHelper.ToObjectDictionary(rawData);
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                string flag = data.TryGetValue("FLAG", out var flagObj)
                    ? Convert.ToString(flagObj) ?? string.Empty
                    : string.Empty;

                string tableFlag = data.TryGetValue("TABLE_FLAG", out var tableObj)
                   ? Convert.ToString(tableObj) ?? string.Empty
                   : string.Empty;

                string vtrNo = data.TryGetValue("VOTERNO", out var voterObj)
                    ? Convert.ToString(voterObj) ?? string.Empty
                    : string.Empty;

                flag = flag.Trim().ToUpperInvariant();
                tableFlag = tableFlag.Trim().ToUpperInvariant();

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                var fileNameParam = new SqlParameter(
                   "@pFILE_NAME", SqlDbType.NVarChar, -1)
                {
                    Direction = ParameterDirection.Output
                };

                var filePathParam = new SqlParameter(
                    "@pFILE_PATH", SqlDbType.NVarChar, -1)
                {
                    Direction = ParameterDirection.Output
                };

                paramList.Add(fileNameParam);
                paramList.Add(filePathParam);

                DataTable dt = _core.ExecProcDt("ReactCrudVoterContactDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);

                outObj.LoginStatus = pJWT_LOGIN_NAME;

                if (outObj.StatusCode != 200)
                    return outObj;

                string storageRoot = Path.GetFullPath(_settings.BasePath);

                string storedFileName = fileNameParam.Value == DBNull.Value
                    ? string.Empty
                    : Convert.ToString(fileNameParam.Value) ?? string.Empty;

                string storedPath = filePathParam.Value == DBNull.Value
                    ? string.Empty
                    : Convert.ToString(filePathParam.Value) ?? string.Empty;

                if (flag is "UPDATE" or "UPDATE_IMAGE")
                {
                    
                    bool hasUploadedFile = files?.Any() == true;
                    bool hasWebcamImage =
                        !string.IsNullOrWhiteSpace(CONTACT_WEBCAM_FILE);

                    if (!hasUploadedFile && !hasWebcamImage)
                        return outObj;

                    if (hasUploadedFile && hasWebcamImage)
                    {
                        outObj.StatusCode = 400;
                        outObj.Message =
                            "Upload either a  file or a webcam image, not both.";
                        return outObj;
                    }

                    if (string.IsNullOrWhiteSpace(storedFileName) ||
                        string.IsNullOrWhiteSpace(storedPath))
                    {
                        outObj.StatusCode = 500;
                        outObj.Message =
                            "The stored procedure did not return the required file name or path.";
                        return outObj;
                    }

                    // Get the filename returned by the stored procedure.
                    string fileName = Path.GetFileName(storedFileName);

                    if (string.IsNullOrWhiteSpace(fileName))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = "Invalid file name.";
                        return outObj;
                    }


                    byte[] imageBytes;
                    string extension;

                    const int maxFileSize = 2 * 1024 * 1024; // 2 MB

                    if (hasUploadedFile)
                    {
                        var file = files!.First();

                        if (file.Length == 0)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "The uploaded file is empty.";
                            return outObj;
                        }

                         extension = Path.GetExtension(file.FileName).ToLowerInvariant();

                        if (extension != ".png" &&
                            extension != ".jpg" &&
                            extension != ".jpeg")
                        {
                            outObj.StatusCode = 400;
                            outObj.Message =
                                "Only PNG, JPG, and JPEG files are allowed.";
                            return outObj;
                        }

                        if (file.Length > maxFileSize)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "Maximum file size is 2 MB.";
                            return outObj;
                        }

                        using var memoryStream = new MemoryStream();
                        file.CopyTo(memoryStream);
                        imageBytes = memoryStream.ToArray();
                    }
                    else
                    {
                        // Webcam image is expected to be PNG.
                        extension = ".png";
                        try
                        {

                            imageBytes = DecodePngDataUrl(
                              CONTACT_WEBCAM_FILE!);
                        }
                        catch (FormatException)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = "Invalid webcam image data.";
                            return outObj;
                        }


                        if (imageBytes.Length == 0 ||
                            imageBytes.Length > maxFileSize)
                        {
                            outObj.StatusCode = 400;
                            outObj.Message =
                                "Webcam image must be between 1 byte and 2 MB.";
                            return outObj;
                        }
                    }
                    // Append the extension before constructing the physical path.
                    // Avoid duplicating it when the stored filename already has it.
                    if (!fileName.EndsWith(
                            extension,
                            StringComparison.OrdinalIgnoreCase))
                    {
                        fileName += extension;
                    }

                    // Resolve the storage folder safely.
                    string targetFolder = GetSafeStoragePath(
                        storageRoot,
                        storedPath);

                    Directory.CreateDirectory(targetFolder);

                    // Physical path now includes the file extension.
                    string fullPath = GetSafeStoragePath(
                        targetFolder,
                        fileName);

                    // Relative path saved in the database.
                    string relativePath = Path.Combine(
                        storedPath,
                        fileName
                    ).Replace("\\", "/");

                    // Create a temporary file in the same folder.
                    string tempPath = Path.Combine(
                        targetFolder,
                        Guid.NewGuid().ToString("N") + ".tmp");

                    string? backupPath = null;
                    bool newFileInstalled = false;

                    try
                    {
                        // Write to a temporary file first.
                        System.IO.File.WriteAllBytes(tempPath, imageBytes);

                        // Keep the old image available for rollback.
                        if (System.IO.File.Exists(fullPath))
                        {
                            backupPath = Path.Combine(
                                targetFolder,
                                Guid.NewGuid().ToString("N") + ".bak");

                            System.IO.File.Move(fullPath, backupPath);
                        }

                        System.IO.File.Move(tempPath, fullPath);

                        newFileInstalled = true;

                        // NOTE: This uses your existing string-only API.
                        // Prefer parameterized SQL through your data-access layer.

                        if (tableFlag == "CONTACT_BOOK")
                        {
                            string updateContactSql =
                              "UPDATE CONTACT_BOOK SET " +
                              $"FILE_NAME={SqlLiteral(fileName)}, " +
                              $"FILE_PATH={SqlLiteral(relativePath)}, " +
                              $"CUSER={SqlLiteral(pJWT_USERID.ToString())}, " +
                              "CDATETIME=GETDATE() " +
                              $"WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} " +
                              $"AND CONT_VTR_NO={SqlLiteral(vtrNo.ToString())}";
                            _core.ExecNonQuery(updateContactSql);
                        }
                        if (tableFlag == "VOTERLIST")
                        {
                            string updateVoterSql =
                            "UPDATE VOTERLIST SET " +
                              $"VTR_FILE_NAME={SqlLiteral(fileName)}, " +
                              $"VTR_FILE_PATH={SqlLiteral(relativePath)} " +
                              $"WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} " +
                              $"AND VOTERNO={SqlLiteral(vtrNo)}";
                            _core.ExecNonQuery(updateVoterSql);


                            string updateVtrContactSql =
                              "UPDATE CONTACT_BOOK SET " +
                              $"FILE_NAME={SqlLiteral(fileName)}, " +
                              $"FILE_PATH={SqlLiteral(relativePath)}, " +
                              $"CUSER={SqlLiteral(pJWT_USERID.ToString())}, " +
                              "CDATETIME=GETDATE() " +
                              $"WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} " +
                              $"AND VOTER_NO={SqlLiteral(vtrNo.ToString())}";
                            _core.ExecNonQuery(updateVtrContactSql);


                        }

                        // Delete the backup only after the database updates succeed.
                        if (backupPath != null &&
                            System.IO.File.Exists(backupPath))
                        {
                            System.IO.File.Delete(backupPath);
                        }

                    }
                    catch
                    {
                        // Remove the new file and restore the old one on failure.
                        if (newFileInstalled &&
                            System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }

                        if (backupPath != null &&
                            System.IO.File.Exists(backupPath))
                        {
                            System.IO.File.Move(backupPath, fullPath);
                        }

                        throw;
                    }
                    finally
                    {
                        if (System.IO.File.Exists(tempPath))
                            System.IO.File.Delete(tempPath);
                    }

                }
                // ----------------------------------------------------
                // DELETE / DELETE_IMAGE: remove physical image
                // ----------------------------------------------------
                if (flag is "DELETE" or "DELETE_IMAGE")
                {
                    if (string.IsNullOrWhiteSpace(storedPath))
                        return outObj;

                    // For delete operations, FILE_PATH may be the full
                    // relative file path or the relative folder path.
                    string deletePath;

                    if (Path.HasExtension(storedPath))
                    {
                        deletePath = GetSafeStoragePath(
                            storageRoot, storedPath);
                    }
                    else if (!string.IsNullOrWhiteSpace(storedFileName))
                    {
                        deletePath = GetSafeStoragePath(
                            GetSafeStoragePath(storageRoot, storedPath),
                            Path.GetFileName(storedFileName));
                    }
                    else
                    {
                        return outObj;
                    }

                    if (System.IO.File.Exists(deletePath))
                    {
                        System.IO.File.Delete(deletePath);
                    }
                }
                
                return outObj;

            }, nameof(CrudVoterContactDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVisitorMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorMasterDetails([FromForm] string input, [FromForm] List<IFormFile> files, [FromForm] string? VM_WEBCAM_FILE = null)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                  string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input) // deserialize JSON string

                 );
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);
                string? pImagePath = string.Empty;
                string? pWebCamImagePath = string.Empty; //28092026
                string flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";

                if (flag == "SAVE" && files?.Any() == true)
                {
                    
                    if (files.Count > 1)
                    {
                        outObj.StatusCode = 500;
                        outObj.Message = "You can upload a maximum of One files.";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }
                    var file = files.First();
                    string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf", ".doc", ".docx" };
                    string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                    // Validate file extension
                    if (!allowedExt.Contains(ext))
                    {
                        outObj.StatusCode = 400;
                        outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG,PDF AND DOCX";
                        outObj.LoginStatus = pJWT_LOGIN_NAME;
                        return outObj;
                    }

                    
                }
                if (flag == "DELETE" || flag == "DELETE_IMAGE")
                {
                    string pQry = @"SELECT  FILE_PATH FROM VISITOR_MASTER  WHERE MP_SEAT_ID = @MP_SEAT_ID AND VISITOR_MAS_ID=@VISITOR_MAS_ID";
                    // Get old MEDIA_DATE from DB (before update)
                    pImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                            new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                            new SqlParameter("@VISITOR_MAS_ID", data["VISITOR_MAS_ID"]?.ToString())

                               }
                          )
                       );
                }
                if (flag == "DELETE" )
                {
                    string pQry = @"SELECT  VM_WEBCAM_PATH FROM VISITOR_MASTER  WHERE MP_SEAT_ID = @MP_SEAT_ID AND VISITOR_MAS_ID=@VISITOR_MAS_ID";

                    pWebCamImagePath = Convert.ToString(
                         _core.ExecScalarText(
                              pQry,
                               new[] {
                            new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                            new SqlParameter("@VISITOR_MAS_ID", data["VISITOR_MAS_ID"]?.ToString())

                               }
                          )
                       );
                }
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                if (outObj.StatusCode == 200)
                {
                    if (files?.Any() == true && (flag == "SAVE" || flag == "UPDATE" ))
                    {
                        if (files.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of One files.";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }
                        var file = files.First();
                        string[] allowedExt = new[] { ".jpg", ".jpeg", ".png", ".pdf", ".docx" };
                        string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";
                        // Validate file extension
                        if (!allowedExt.Contains(ext))
                        {
                            outObj.StatusCode = 400;
                            outObj.Message = $"Invalid file type ({ext}). Allowed: JPG, PNG,PDF  AND DOCX";
                            outObj.LoginStatus = pJWT_LOGIN_NAME;
                            return outObj;
                        }

                        
                        // Prepare storage paths
                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "visitorAttachedFiles");

                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        if (!Directory.Exists(finalFolder))
                        {
                            Directory.CreateDirectory(finalFolder);
                        }
                       
                        string FileName = $"VM_{pJWT_MP_SEAT_ID}_{outObj.RetID}{ext}"; 
                        string relativePath = Path.Combine(baseFolder, FileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, FileName);
                        // ✅ If file already exists, delete it before saving
                        if (System.IO.File.Exists(fullPath))
                        {
                            System.IO.File.Delete(fullPath);
                        }

                        // ✅ Save the uploaded file to server
                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            //await file.CopyToAsync(stream); // file is IFormFile
                            file.CopyTo(stream); // sync version
                        }

                        string userId = pJWT_USERID.ToString();

                        string vQryUpdateStatus = $@"
                                DECLARE @uid VARBINARY(128);
                                
                                SET @uid = CONVERT(VARBINARY(128), {SqlLiteral(userId)});
                                
                                -- Set user ID for the current SQL connection
                                 SET CONTEXT_INFO @uid;

                            UPDATE VISITOR_MASTER SET " +
                             $"VIS_FILE={SqlLiteral(FileName)}, " +
                             $"FILE_PATH={SqlLiteral(relativePath)}, " +
                             $"CUSER={SqlLiteral(userId)}, " +
                             "CDATETIME=GETDATE() " +
                             $"WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} " +
                             $" AND VISITOR_MAS_ID={SqlLiteral(outObj.RetID.ToString())}";
                             
                        _core.ExecNonQuery(vQryUpdateStatus);
                    }
                    //28092026 start WEBCAM IMAGE SAVE
                    if (!string.IsNullOrWhiteSpace(VM_WEBCAM_FILE))
                    {
                        var parts = VM_WEBCAM_FILE.Split(',');
                        if (parts.Length == 2)
                        {
                            byte[] imgBytes = Convert.FromBase64String(parts[1]);

                            string storageRoot = _settings.BasePath;

                            string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "WebCamImg");

                            string finalFolder = Path.Combine(storageRoot, baseFolder);

                            Directory.CreateDirectory(finalFolder);

                            string fileName = $"{pJWT_MP_SEAT_ID}_WebCam_{outObj.RetID}.jpg";
                            string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                            string fullPath = Path.Combine(finalFolder, fileName);

                            if (System.IO.File.Exists(fullPath))
                                System.IO.File.Delete(fullPath);

                            System.IO.File.WriteAllBytes(fullPath, imgBytes);

                            string vQryUpdateStatus = $"UPDATE VISITOR_MASTER SET VM_WEBCAM_IMG='" + fileName + "' ,VM_WEBCAM_PATH='" + relativePath + "' WHERE MP_SEAT_ID='" + pJWT_MP_SEAT_ID + "' AND VISITOR_MAS_ID='" + outObj.RetID + "' ";
                            _core.ExecNonQuery(vQryUpdateStatus);

                        }
                    }
                    //28092026 End 
                    if (flag == "DELETE" || flag == "DELETE_IMAGE")
                    {
                        // Base folder
                        string baseFolderPath = _settings.BasePath;
                        if (!string.IsNullOrEmpty(pImagePath))
                        {
                            // Build full file path
                            string fullFilePath = Path.Combine(baseFolderPath, pImagePath.Replace("/", "\\"));
                            if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);
                                // ✅ Step 2: Check parent folder
                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                         Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true); // delete folder if empty
                                }
                            }
                        }
                        //28092026
                        if (!string.IsNullOrEmpty(pWebCamImagePath) && flag == "DELETE")
                        {
                            // Build full file path
                            string fullFilePath = Path.Combine(baseFolderPath, pWebCamImagePath.Replace("/", "\\"));
                            if (!string.IsNullOrWhiteSpace(fullFilePath) && System.IO.File.Exists(fullFilePath))
                            {
                                System.IO.File.Delete(fullFilePath);
                                // ✅ Step 2: Check parent folder
                                string? parentFolder = Path.GetDirectoryName(fullFilePath);
                                if (!string.IsNullOrWhiteSpace(parentFolder) &&
                                         Directory.Exists(parentFolder) &&
                                        !Directory.EnumerateFileSystemEntries(parentFolder).Any())
                                {
                                    Directory.Delete(parentFolder, true); // delete folder if empty
                                }
                            }
                        }

                    }
                }

                return outObj;

            }, nameof(CrudVisitorMasterDetails), out _, skipTokenCheck: false));
        }

        //[HttpPost("GetVisitorMasterDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVisitorMasterDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );


        //        DataTable dt = _core.ExecProcDt("ReactVisitorMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);


        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

                

        //        return outObj;
        //    }, nameof(GetVisitorMasterDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetVisitorMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactVisitorMasterDetails");

            }, nameof(GetVisitorMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVisitorDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorDetails([FromForm] string input, [FromForm] List<IFormFile> VIS_INWARD_FILE, [FromForm] string? VIS_WEBCAM_FILE=null)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                // ---------------------------------------------
                // STEP 1 — Read Wrapper
                // ---------------------------------------------
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(
                    string.IsNullOrEmpty(input) ? new { } : ApiHelper.ToObject(input)
                );

                var data = ApiHelper.ToObjectDictionary(rawData);
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                string flag = data.GetValueOrDefault("FLAG")?.ToString() ?? "";
                string pVIS_REASON = data.GetValueOrDefault("VIS_REASON")?.ToString() ?? "";

                string? pInwardFilePath = string.Empty;
                string? pWebCamFilePath = string.Empty;


                // ---------------------------------------------
                // STEP 2 — BEFORE DELETE: fetch old file paths
                // ---------------------------------------------

                if (flag =="DELETE" || flag == "DELETE_IMAGE")
                {
                    string? pInwardQry = @"SELECT VIS_INWARD_FILE_PATH FROM VISITOR  WHERE MP_SEAT_ID = @MP_SEAT_ID AND VIS_SRNO=@VIS_SRNO";
                    

                    var inwardFilePathObj = _core.ExecScalarText(
                       pInwardQry,
                       new[] {
                           new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                           new SqlParameter("@VIS_SRNO", data["VIS_SRNO"]?.ToString())
                       }
                    );
                    pInwardFilePath = inwardFilePathObj != null ? Convert.ToString(inwardFilePathObj) : string.Empty;
                }


                // ---------------------------------------------
                // STEP 3 — CALL PROCEDURE
                // ---------------------------------------------

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);

                if (outObj.StatusCode != 200)
                    return outObj;

                // ---------------------------------------------
                // STEP 4 — SAVE & UPDATE LOGIC
                // ---------------------------------------------
                if (flag == "SAVE" || flag == "UPDATE")
                {
                    // -----------------------------------------
                    // 4A — SAVE ONLY: GET REASON_MAX & INWARD NO
                    // -----------------------------------------
                    if (flag == "SAVE")
                    {
                        string pQry =
                            @"SELECT ISNULL(MAX(REASON_MAX_SRNO),0)+1 AS REASON_MAX,
                               REASON_SHORT_NAME
                      FROM REASON_MASTER
                      WHERE REASON_MAS_ID=@VIS_REASON
                      GROUP BY REASON_SHORT_NAME";

                        DataTable dt2 = _core.ExecDtText(
                            pQry,
                            new[] { new SqlParameter("@VIS_REASON", pVIS_REASON) }
                        );

                        if (dt2.Rows.Count > 0)
                        {
                            string reasonMax =
                                $"{dt2.Rows[0]["REASON_SHORT_NAME"]}/{dt2.Rows[0]["REASON_MAX"]}";
                            outObj.ExtraData["REASON_MAXSRNO"] = reasonMax;
                        }

                        string inwardQry =
                        @"SELECT VIS_INWARD_LETTER_NO FROM VISITOR
                          WHERE MP_SEAT_ID=@MP_SEAT_ID AND VIS_SRNO=@VIS_SRNO";

                        string? inwardNo = Convert.ToString(
                            _core.ExecScalarText(
                                inwardQry,
                                new[] {
                            new SqlParameter("@MP_SEAT_ID", pJWT_MP_SEAT_ID),
                            new SqlParameter("@VIS_SRNO", outObj.RetID)
                                })
                        );

                        outObj.ExtraData["VIS_INWARD_LETTER_NO"] = inwardNo ?? string.Empty;
                    }
                    // -----------------------------------------
                    // 4B — INWARD FILE UPLOAD
                    // -----------------------------------------
                    if (VIS_INWARD_FILE != null && VIS_INWARD_FILE.Any())
                    {
                        if (VIS_INWARD_FILE.Count > 1)
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "You can upload a maximum of ONE file only.";
                            return outObj;
                        }

                        var file = VIS_INWARD_FILE.First();
                        string ext = Path.GetExtension(file.FileName)?.ToLower() ?? "";

                        string[] allowedExt = { ".jpg", ".jpeg", ".png", ".pdf", ".doc", ".docx", ".xls", ".xlsx" };

                        if (!allowedExt.Contains(ext))
                        {
                            outObj.StatusCode = 500;
                            outObj.Message = "Only jpg, jpeg, png, pdf, doc, docx, xls, xlsx files are allowed.";
                            return outObj;
                        }

                        //if (file.Length > 2 * 1024 * 1024)
                        //{
                        //    outObj.StatusCode = 400;
                        //    outObj.Message = $"File '{file.FileName}' exceeds 2MB limit.";
                        //    return outObj;
                        //}

                        string storageRoot = _settings.BasePath;
                        string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "visitorAttachedFiles");
                        string finalFolder = Path.Combine(storageRoot, baseFolder);
                        Directory.CreateDirectory(finalFolder);

                        string fileName = $"{pJWT_MP_SEAT_ID}_{outObj.RetID}{ext}";
                        string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                        string fullPath = Path.Combine(finalFolder, fileName);

                        if (System.IO.File.Exists(fullPath))
                            System.IO.File.Delete(fullPath);

                        using (var stream = new FileStream(fullPath, FileMode.Create))
                        {
                            file.CopyTo(stream);
                        }

                        string userId = pJWT_USERID.ToString();

                        string vQryUpdateStatus = $@"
                            {ApiHelper.GetSetContextInfoSql(userId)}
  
                            UPDATE VISITOR SET 
                                   VIS_INWARD_DOCUMENT={SqlLiteral(fileName)}, 
                                   VIS_INWARD_FILE_PATH={SqlLiteral(relativePath)},
                                   VIS_UPDATE_ID ={SqlLiteral(userId)}, 
                                   VIS_UPDATE_DATETIME =GETDATE() 
                            WHERE MP_SEAT_ID={SqlLiteral(pJWT_MP_SEAT_ID.ToString())} 
                                  AND VIS_SRNO={SqlLiteral(outObj.RetID.ToString())}";
                        _core.ExecNonQuery(vQryUpdateStatus);
                    }

                    // -----------------------------------------
                    // 4C — WEBCAM IMAGE SAVE
                    // -----------------------------------------
                    if (!string.IsNullOrWhiteSpace(VIS_WEBCAM_FILE))
                    {
                        var parts = VIS_WEBCAM_FILE.Split(',');
                        if (parts.Length == 2)
                        {
                            byte[] imgBytes = Convert.FromBase64String(parts[1]);

                            string storageRoot = _settings.BasePath;
                            string baseFolder = Path.Combine("image", $"MP_{pJWT_MP_SEAT_ID}", "WebCamImg");
                            string finalFolder = Path.Combine(storageRoot, baseFolder);
                            Directory.CreateDirectory(finalFolder);

                            string fileName = $"{pJWT_MP_SEAT_ID}_WebCam_{outObj.RetID}.jpg";
                            string relativePath = Path.Combine(baseFolder, fileName).Replace("\\", "/");
                            string fullPath = Path.Combine(finalFolder, fileName);

                            if (System.IO.File.Exists(fullPath))
                                System.IO.File.Delete(fullPath);

                            System.IO.File.WriteAllBytes(fullPath, imgBytes);

                            string vQryUpdateStatus = $"UPDATE VISITOR SET VIS_WEBCAM_IMG='" + fileName + "' ,VIS_WEBCAM_FILE_PATH='" + relativePath + "' WHERE MP_SEAT_ID='" + pJWT_MP_SEAT_ID + "' AND VIS_SRNO='" + outObj.RetID + "' ";
                            _core.ExecNonQuery(vQryUpdateStatus);
                        }
                    }
                }
                // ---------------------------------------------
                // STEP 5 — DELETE FILES
                // ---------------------------------------------
                if (flag == "DELETE" || flag == "DELETE_IMAGE")
                {
                    DeletePhysicalFile(pInwardFilePath!);
                    DeletePhysicalFile(pWebCamFilePath);
                }


                return outObj;

            }, nameof(CrudVisitorDetails), out _, skipTokenCheck: false));

        }

        // --------------------------------------------------
        // SAFE FILE DELETE
        // --------------------------------------------------
        private void DeletePhysicalFile(string relativePath)
        {
            if (string.IsNullOrEmpty(relativePath))
                return;

            string? physicalPath = Path.Combine(_settings.BasePath, relativePath.Replace("/", "\\"));

            if (System.IO.File.Exists(physicalPath))
            {
                System.IO.File.Delete(physicalPath);

                string? folder = Path.GetDirectoryName(physicalPath);
                if (folder != null && Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any())
                {
                    Directory.Delete(folder, true);
                }
            }
        }

        private bool DeletePhysicalFileWithMessage(string relativePath, out string errorMessage)
        {
            errorMessage = string.Empty;

            try
            {
                if (string.IsNullOrEmpty(relativePath))
                    return true;

                // 2. Normalize the path
                relativePath = relativePath.Replace("/", "\\").TrimStart('\\');

                // 3. Build full physical path
                string physicalPath = Path.Combine(_settings.BasePath, relativePath);

                // 4. Security Check → Prevent deleting outside BasePath
                string fullBase = Path.GetFullPath(_settings.BasePath);
                string fullTarget = Path.GetFullPath(physicalPath);

                if (!fullTarget.StartsWith(fullBase, StringComparison.OrdinalIgnoreCase))
                {
                    errorMessage = "Invalid file path detected.";
                    return false;
                }

                // 5. Delete file if exists
                if (System.IO.File.Exists(physicalPath))
                {
                    System.IO.File.Delete(physicalPath);

                    string folder = Path.GetDirectoryName(physicalPath);

                    if (Directory.Exists(folder) &&
                        !Directory.EnumerateFileSystemEntries(folder).Any())
                    {
                        Directory.Delete(folder, true);
                    }
                }

                return true;
            }
            catch (Exception ex)
            {
                errorMessage = ex.Message;
                return false;
            }
        }


        [HttpPost("GetVisitorWorkDetailsList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorWorkDetailsList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                var pTotalAmount = new SqlParameter("@pTotalAmount", SqlDbType.Int)
                {
                    Direction = ParameterDirection.Output
                };
                paramList.Add(pTotalAmount);

                //DataTable dt = _core.ExecProcDt("ReactVisitorWorkDetails", paramList.ToArray());
                //ApiHelper.SetDataTableListOutput(dt, outObj);

                 DataSet ds = _core.ExecProcDs("ReactVisitorWorkDetails", paramList.ToArray());
                DataTable dt = (ds != null && ds.Tables.Count > 0) ? ds.Tables[0] : new DataTable();
                ApiHelper.SetDataTableListOutput(dt, outObj); //ds.Tables[0]


                SetOutput(pStatus, pMsg, outObj);

                // Read @pTotalAmount output value safely
                if (pTotalAmount.Value != DBNull.Value)
                {
                    outObj.ExtraData["TotalAmount"] = Convert.ToInt32(pTotalAmount.Value);
                }
                // COLUMN LIST (Table 1)
                if (ds.Tables.Count > 1 && ds.Tables[1] != null && ds.Tables[1].Rows.Count > 0)
                {
                    outObj.ExtraData["COLUMN_LIST"] =
                       ds.Tables[1].Rows[0]["COLUMN_JSON"]?.ToString() ?? "[]";
                }

              

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;

            }, nameof(GetVisitorWorkDetailsList), out _, skipTokenCheck: false));
        }

        public static List<string> GetColumnListFromDataTable(DataTable dt)
        {
            if (dt == null) return new List<string>();

            return dt.Columns.Cast<DataColumn>()
                     .Select(c => c.ColumnName)
                     .ToList();
        }

        public static List<string> GetLabelListFromDataTable(DataTable dt)
        {
            if (dt == null || dt.Rows.Count == 0)
                return new List<string>();

            return dt.AsEnumerable()
                     .Select(r => r[0]?.ToString() ?? string.Empty)
                     .Where(x => !string.IsNullOrWhiteSpace(x))
                     .ToList();
        }



        //[HttpPost("GetReasonDetailsFormFieldData")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetReasonDetailsFormFieldData([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: false,
        //            includeWhere: false

        //        );

        //        var pFORM_IS_DISABLE = new SqlParameter("@pFORM_IS_DISABLE", SqlDbType.VarChar,500)
        //        {
        //            Direction = ParameterDirection.Output
        //        };
        //        paramList.Add(pFORM_IS_DISABLE);

        //        DataTable dt = _core.ExecProcDt("ReactReasonDetailsFormFieldData", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        // Read @pTotalAmount output value safely
        //        if (pFORM_IS_DISABLE.Value != DBNull.Value)
        //        {
        //            outObj.ExtraData["FORM_IS_DISABLE"] = Convert.ToString(pFORM_IS_DISABLE.Value);
        //        }

        //        SetOutput(pStatus, pMsg, outObj);
        //        return outObj;

        //    }, nameof(GetReasonDetailsFormFieldData), out _, skipTokenCheck: false));


        //}

        [HttpPost("GetReasonDetailsFormFieldData")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetReasonDetailsFormFieldData([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalListWithoutPagination(input, "ReactReasonDetailsFormFieldData",
                     new List<OutParamSpec>
                       {
                           new OutParamSpec
                           {
                               Name = "FORM_IS_DISABLE",
                               Type = SqlDbType.VarChar,
                               Size = 500

                           }
                        }

                    );

            }, nameof(GetReasonDetailsFormFieldData), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVisitorReasonDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorReasonDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorReasonDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);

                return outObj;

            }, nameof(CrudVisitorReasonDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudDraftLetterHistoryDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudDraftLetterHistoryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudDraftLetterHistoryDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);

                return outObj;

            }, nameof(CrudDraftLetterHistoryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudMailMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudMailMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudMailMasterDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);


                return outObj;

            }, nameof(CrudMailMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetMailMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetMailMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );


                DataTable dt = _core.ExecProcDt("ReactMailMasterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetMailMasterDetails), out _, skipTokenCheck: false));
        }

        //Its Universal For Letter Print - Except Visitor Letter
        [HttpPost("GetLetterPrintDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetLetterPrintDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactEventLetterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;
            }, nameof(GetLetterPrintDetails), out _, skipTokenCheck: false));
        }


        //Its Letter Print -  Visitor Letter

        [HttpPost("GetVisitorDetailsForLetterPrint")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorDetailsForLetterPrint([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactVisitorLetterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;
            }, nameof(GetVisitorDetailsForLetterPrint), out _, skipTokenCheck: false));
        }

        [HttpPost("GetDetailsForNoteSheetLetterPrint")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDetailsForNoteSheetLetterPrint([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactNotesheetLetterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;
            }, nameof(GetDetailsForNoteSheetLetterPrint), out _, skipTokenCheck: false));
        }

        [HttpPost("GetUniversalDropDownList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetUniversalDropDownList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false

                );

                DataTable dt = _core.ExecProcDt("ReactUniversalDropDownList", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);
                return outObj;
            }, nameof(GetUniversalDropDownList), out _, skipTokenCheck: false));
        }

        // Assembly And Booth Wise 
        [HttpPost("GetAssemblyBoothWisePPPCSummaryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetAssemblyBoothWisePPPCSummaryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactAssemblyBoothWisePPPCSummaryDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetAssemblyBoothWisePPPCSummaryDetails), out _, skipTokenCheck: false));
        }

        // Assembly - Mandotory
        [HttpPost("GetPPPCSummaryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetPPPCSummaryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactPPPCSummaryDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetPPPCSummaryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetSingleVoterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSingleVoterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactSingleVoterDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetSingleVoterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetVoterIdCardDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVoterIdCardDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Extract search, paging
                var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: true,
                    includeWhere: true,
                    pageIndex: pageIndex,
                    pageSize: pageSize
                );

                DataTable dt = _core.ExecProcDt("ReactVoterIdCardDetails", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                // ✅ Apply pagination only if both values are set
                if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
                {
                    PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString(), pageIndex.Value, pageSize.Value);
                }

                return outObj;
            }, nameof(GetVoterIdCardDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVoterCardDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVoterCardDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperCrudObjectData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: false
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVoterCardDetails", paramList.ToArray());
                SetOutput(pStatus, pMsg, outObj);
                return outObj;

            }, nameof(CrudVoterCardDetails), out _, skipTokenCheck: false));


        }

        //[HttpPost("GetVoterListDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVoterListDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactVoterListDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetVoterListDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetVoterListDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVoterListDetails([FromBody] object input) {

            return Ok(ExecuteWithHandling(() => {

                return ExecuteUniversalList(input, "ReactVoterListDetails",null, "VOTERLIST");

            }, nameof(GetVoterListDetails), out _, skipTokenCheck: false));

        }


        //[HttpPost("GetKeyVotersDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetKeyVotersDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactKeyVotersDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetKeyVotersDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetKeyVotersDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetKeyVotersDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactKeyVotersDetails");

            }, nameof(GetKeyVotersDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudKeyVotersDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudKeyVotersDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudKeyVotersDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudKeyVotersDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetTirthDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetTirthDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );


        //        DataTable dt = _core.ExecProcDt("ReactTirthDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetTirthDetails), out _, skipTokenCheck: false));
        //}


        [HttpPost("GetTirthDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetTirthDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactTirthDetails");

            }, nameof(GetTirthDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudTirthDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudTirthDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudTirthDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);


                return outObj;

            }, nameof(CrudTirthDetails), out _, skipTokenCheck: false));
        }


        //[HttpPost("GetVisitorWithPeoplesDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetVisitorWithPeoplesDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );


        //        DataTable dt = _core.ExecProcDt("ReactVisitorWithPeopleMasterDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetVisitorWithPeoplesDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetVisitorWithPeoplesDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetVisitorWithPeoplesDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactVisitorWithPeopleMasterDetails");

            }, nameof(GetVisitorWithPeoplesDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudVisitorWithPeopleDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudVisitorWithPeopleDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                   data: data,
                   keys: filterKeys,
                   mpSeatId: pJWT_MP_SEAT_ID,
                   userId: pJWT_USERID,
                   includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudVisitorWithPeopleDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);


                return outObj;

            }, nameof(CrudVisitorWithPeopleDetails), out _, skipTokenCheck: false));
        }

        //Not Working
        [HttpPost("GetDynamicColumnList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDynamicColumnList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);


                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    includeTotalCount: false,
                    includeWhere: false
                );


                DataTable dt = _core.ExecProcDt("ReactDynamicColumnList", paramList.ToArray());
                ApiHelper.SetDataTableListOutput(dt, outObj);
                SetOutput(pStatus, pMsg, outObj);

                return outObj;

            }, nameof(GetDynamicColumnList), out _, skipTokenCheck: false));

        }

        [HttpPost("CrudProcedureColumnMappingTableDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudProcedureColumnMappingTableDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudProcedureColumnMappingTableDetails", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudProcedureColumnMappingTableDetails), out _, skipTokenCheck: false));

        }

        //[HttpPost("GetProcedureColumnMappingTableDetails")]
        //[CheckMenuAccess("VIEW")]
        //public IActionResult GetProcedureColumnMappingTableDetails([FromBody] object input)
        //{
        //    return Ok(ExecuteWithHandling(() =>
        //    {
        //        var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

        //        var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
        //        var filterKeys = ApiHelper.GetFilteredKeys(data);

        //        // Extract search, paging
        //        var (pSearch, pageIndex, pageSize) = ApiHelper.GetSearchAndPagingObject(data);

        //        // Step 2: Build SQL parameters (advanced dynamic approach)
        //        var (paramList, pStatus, pMsg, pTotalCount, pWhere) = SqlParamBuilderWithAdvanced.BuildAdvanced(
        //            data: data,
        //            keys: filterKeys,
        //            mpSeatId: pJWT_MP_SEAT_ID,
        //            includeTotalCount: true,
        //            includeWhere: true,
        //            pageIndex: pageIndex,
        //            pageSize: pageSize
        //        );

        //        DataTable dt = _core.ExecProcDt("ReactProcedureColumnMappingTableDetails", paramList.ToArray());
        //        ApiHelper.SetDataTableListOutput(dt, outObj);
        //        SetOutput(pStatus, pMsg, outObj);

        //        // ✅ Apply pagination only if both values are set
        //        if (pTotalCount != null && pageIndex.HasValue && pageSize.HasValue)
        //        {
        //            PaginationHelper.ApplyPagination(outObj, pTotalCount.Value?.ToString() ?? "0", pageIndex.Value, pageSize.Value);
        //        }

        //        return outObj;
        //    }, nameof(GetProcedureColumnMappingTableDetails), out _, skipTokenCheck: false));
        //}

        [HttpPost("GetProcedureColumnMappingTableDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetProcedureColumnMappingTableDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactProcedureColumnMappingTableDetails");

            }, nameof(GetProcedureColumnMappingTableDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("SendSMSService123")]
        public async Task<WrapperListData> SendSMSService123([FromBody] object input)
        {

            var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
            var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
            var filterKeys = ApiHelper.GetFilteredKeys(data);

            // Step 2: Build SQL parameters (advanced dynamic approach)
            var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                data: data,
                keys: filterKeys,
                mpSeatId: pJWT_MP_SEAT_ID,
                includeTotalCount: false,
                includeWhere: false
            );

            DataTable dt = _core.ExecProcDt("ReactSMSServiceDetails", paramList.ToArray());
            ApiHelper.SetDataTableListOutput(dt, outObj);
            SetOutput(pStatus, pMsg, outObj);
            if (outObj.StatusCode == 200 && dt != null && dt.Rows.Count > 0)
            {
                // don’t populate DataList, just use dt for config
                outObj.DataList = null;
                string? smsApiUrl = dt.Rows[0]["SMS_API"].ToString();
                string? smsBalApiUrl = dt.Rows[0]["SMS_BALANCE_API"].ToString();

                if (!string.IsNullOrEmpty(smsApiUrl) && data.ContainsKey("MOBNO_LIST"))
                {

                    // 🔹 Step 1: Get balance ONCE
                    string balanceValue = "";
                    try
                    {
                        using var client = new HttpClient();
                        string jsonString = await client.GetStringAsync(smsBalApiUrl);
                        JObject jsonObject = JObject.Parse(jsonString);
                        balanceValue = (string)jsonObject["balance"];
                    }
                    catch (Exception ex)
                    {
                        balanceValue = "ERROR: " + ex.Message;
                    }

                    // 🔹 Step 2: Prepare numbers
                    string mobNoList = data["MOBNO_LIST"]?.ToString() ?? string.Empty;
                    // Split by comma, trim whitespace
                    List<string> mobileNumbers = mobNoList.Split(',')
                          .Select(x => x.Trim())
                          .Where(x => !string.IsNullOrWhiteSpace(x))
                          .ToList();

                    int successCount = 0;
                    int failureCount = 0;
                    using var httpClient = new HttpClient();

                    // 🔹 Step 3: Send SMS in parallel
                    var tasks = mobileNumbers.Select(async mob =>
                    {
                        string finalUrl = smsApiUrl.Replace("{0}", Uri.EscapeDataString(mob));

                        try
                        {
                            HttpResponseMessage response = await httpClient.GetAsync(finalUrl);
                            if (response.IsSuccessStatusCode)
                            {
                                string responseContent = await response.Content.ReadAsStringAsync();
                                Interlocked.Increment(ref successCount);
                                Console.WriteLine($"✅ SMS sent to {mob}. API Response: {responseContent}");
                            }
                            else
                            {
                                Interlocked.Increment(ref failureCount);
                                Console.WriteLine($"❌ Failed for {mob}. StatusCode: {response.StatusCode}");
                            }
                        }
                        catch (Exception ex)
                        {
                            Interlocked.Increment(ref failureCount);
                            Console.WriteLine($"⚠️ Error while sending SMS to {mob}: {ex.Message}");
                        }
                    });
                    await Task.WhenAll(tasks);
                    // 📊 Aggregate result
                    int totalNumbers = mobileNumbers.Count;

                    outObj.ExtraData["SMS_SERVICE_DETAILS"] = new
                    {
                        TotalNumbers = totalNumbers,
                        TotalSent = successCount,
                        TotalFailed = failureCount,
                        Message = $"SUCCESS: {successCount}, FAILED: {failureCount}, TOTAL: {totalNumbers}"

                    };
                    // 📝 Log into DB
                    string flag = data.ContainsKey("FLAG") ? data["FLAG"]?.ToString() ?? "" : "";
                    string? MAS_ID = null;
                    if (data.ContainsKey("MAS_ID") && !string.IsNullOrWhiteSpace(data["MAS_ID"]?.ToString()))
                    {
                        MAS_ID = data["MAS_ID"].ToString();
                    }
                    string vQryStatus = $@"
                    INSERT INTO DAILY_SMS_LOG_MASTER 
                    (MP_SEAT_ID, DAILY_SMS_TYPE, DAILY_SMS_TOTAL_COUNT,DAILY_SMS_MOBILE_NO_LIST,SMS_BALANCE,OTHER_TABLE_MAS_ID) 
                    VALUES ('{pJWT_MP_SEAT_ID}', '{flag}', {totalNumbers},'{mobNoList}','{balanceValue}','{MAS_ID}')";
                    _core.ExecNonQuery(vQryStatus);

                    if (flag == "APPOINTMENT")
                    {
                        string vQryUpdateStatus = $@"
                             UPDATE MP_APPOINTMENT 
                             SET SMS_STATUS='Y'  
                             WHERE MP_SEAT_ID='{pJWT_MP_SEAT_ID}' 
                             AND APPOINTMENT_STATUS='ACCEPTED' 
                             AND SMS_STATUS IS NULL
                             AND (MOBNO IN ({string.Join(",", mobileNumbers.Select(m => $"'{m}'"))})
                                  OR ALTR_MOBNO IN ({string.Join(",", mobileNumbers.Select(m => $"'{m}'"))}))";
                        _core.ExecNonQuery(vQryUpdateStatus);

                    }

                }
            }
            return outObj;


        }

        [HttpPost("CrudGoogleDraftLetterSettings")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudGoogleDraftLetterSettings([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });
                var data = ApiHelper.ToObjectDictionary(rawData); // Dictionary<string, object>
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // Step 2: Build SQL parameters (advanced dynamic approach)
                var (paramList, pStatus, pMsg, pRetId) = SqlParamBuilderWithAdvancedCrud.BuildAdvanced(
                    data: data,
                    keys: filterKeys,
                    mpSeatId: pJWT_MP_SEAT_ID,
                    userId: pJWT_USERID,
                    includeRetId: true
                );

                DataTable dt = _core.ExecProcDt("ReactCrudGoogleDraftLetterSettings", paramList.ToArray());
                SetOutputParamsWithRetId(pStatus, pMsg, pRetId, outObj);
                return outObj;

            }, nameof(CrudGoogleDraftLetterSettings), out _, skipTokenCheck: false));

        }

        [HttpPost("GetGoogleDraftLetterSettings")] //152.
        [CheckMenuAccess("VIEW")]
        public IActionResult GetGoogleDraftLetterSettings([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactGoogleDraftLetterSettings");

            }, nameof(GetGoogleDraftLetterSettings), out _, skipTokenCheck: false));
        }

       
        
        [HttpPost("GetUniversalEventMobileList")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetUniversalEventMobileList([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactUniversalEventMobileList");

            }, nameof(GetUniversalEventMobileList), out _, skipTokenCheck: false));
        }

        [HttpPost("GetSMSTemplateMasterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetSMSTemplateMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {

                return ExecuteUniversalList(input, "ReactSMSTemplateMasterDetails");

            }, nameof(GetSMSTemplateMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudSMSTemplateMasterDetails")]
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudSMSTemplateMasterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalCrudWithRetId(input, "ReactCrudSMSTemplateMasterDetails");

            }, nameof(CrudSMSTemplateMasterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetDispatchLetterDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetDispatchLetterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactDispatchLetterDetails", new List<OutParamSpec>
                     {
                         new OutParamSpec
                         {
                             Name = "LAST_DISPATCH_NO",
                             Type = SqlDbType.VarChar,
                             Size = 10
                         }
                      });

            }, nameof(GetDispatchLetterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("CrudDispatchLetterDetails")] //109.
        [CheckMenuAccess("AUTO")]
        public IActionResult CrudDispatchLetterDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalCrudWithRetId(input, "ReactCrudDispatchLetterDetails");

            }, nameof(CrudDispatchLetterDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("GetTableHistoryDetails")]
        [CheckMenuAccess("VIEW")]
        public IActionResult GetTableHistoryDetails([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                return ExecuteUniversalList(input, "ReactTableHistoryDetails");

            }, nameof(GetTableHistoryDetails), out _, skipTokenCheck: false));
        }

        [HttpPost("SendSMSService")]
        [Authorize]
        public async Task<WrapperListData> SendSMSService([FromBody] object input)
        {

            var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

            // ---------------------------------------------
            // STEP 2: Convert input to Dictionary
            // ---------------------------------------------
            var data = ApiHelper.ToObjectDictionary(rawData);

            string pTEMPLATE_NAME = data.ContainsKey("TEMPLATE_NAME") ? data["TEMPLATE_NAME"]?.ToString() ?? "" : "";

            // ✅ Resolve IDs (JWT → Body fallback)
            string? mpSeatId = ResolveValue(pJWT_MP_SEAT_ID, data, "MP_SEAT_ID");
            string? userId = ResolveValue(pJWT_USERID, data, "USERID");

            

            // 3️⃣ Remove MP_SEAT_ID and USERID from dictionary (so they don't repeat)
            data.Remove("MP_SEAT_ID");
            data.Remove("USERID");

            string pUNIVERSAL_MESSAGE = data.ContainsKey("UNIVERSAL_MESSAGE") ? data["UNIVERSAL_MESSAGE"]?.ToString() ?? "" : "";
            var filterKeys = ApiHelper.GetFilteredKeys(data);



            // Step 2: Build SQL parameters (advanced dynamic approach)
            var (paramList, pStatus, pMsg, _, _) = SqlParamBuilderWithAdvanced.BuildAdvanced(
                data: data,
                keys: filterKeys,
                mpSeatId: mpSeatId,
                userId: userId,
                includeTotalCount: false,
                includeWhere: false
            );

            // OUTPUT -  DAILY SMS TYPE (STRING)
            SqlParameter pDAILY_SMS_TYPE = new SqlParameter("@pDAILY_SMS_TYPE", SqlDbType.NVarChar, 200);
            pDAILY_SMS_TYPE.Direction = ParameterDirection.Output;
            paramList.Add(pDAILY_SMS_TYPE);

            DataTable dt = _core.ExecProcDt("ReactSMSServiceDetails", paramList.ToArray());
            ApiHelper.SetDataTableListOutput(dt, outObj);
            SetOutput(pStatus, pMsg, outObj);

            // -----------------------------
            // SMS Sending Logic
            // -----------------------------
            if (outObj.StatusCode != 200 || dt == null || dt.Rows.Count == 0)
                return outObj;

            outObj.DataList = new List<Dictionary<string, string>>(); //null;

            string? smsApiUrl = Convert.ToString(dt.Rows[0]["SMS_API"]);
            string? smsBalApiUrl = Convert.ToString(dt.Rows[0]["SMS_BALANCE_API"]);
            string? dailySmsType = Convert.ToString(pDAILY_SMS_TYPE.Value);
            string? smsBalanceValue = null;

            if (!string.IsNullOrEmpty(smsBalApiUrl)) {
                using var client = new HttpClient();
                string jsonString = await client.GetStringAsync(smsBalApiUrl);
                JObject jsonObject = JObject.Parse(jsonString);
                smsBalanceValue = (string)jsonObject["balance"];

            }

            // ---------------------------------------------
            // Resolve Mobile Numbers (Body → DT fallback)
            // ---------------------------------------------
            string mobNoList = string.Empty;
            string masId = string.Empty;

            if (data.TryGetValue("MOBNO_LIST", out var mobObj))
                mobNoList = Convert.ToString(mobObj) ?? string.Empty;

            if (data.TryGetValue("MAS_ID", out var masObj))
                masId = Convert.ToString(masObj) ?? string.Empty;

            if (string.IsNullOrWhiteSpace(mobNoList) && dt.Columns.Contains("MOBNO_LIST"))
                mobNoList = Convert.ToString(dt.Rows[0]["MOBNO_LIST"]) ?? string.Empty;

            // 🔹 Clean & validate mobile numbers

            List<string> mobileNumbers = mobNoList
                .Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim())
                .Where(x => x.Length == 10 && x.All(char.IsDigit))
                .Distinct()
                .ToList();

            if (mobileNumbers.Count == 0)
            {
                outObj.StatusCode = 400;
                outObj.Message = "No valid mobile numbers provided.";
                outObj.LoginStatus = pJWT_LOGIN_NAME;
                return outObj;
            }
            string mobileNoCsv = string.Join(",", mobileNumbers);
            // ---------------------------------------------
            // Send SMS
            // ---------------------------------------------
            int successCount = 0;
            int failureCount = 0;

            using var httpClient = new HttpClient();

            // 🔹 SINGLE MOBILE (no foreach)
            if (mobileNumbers.Count == 1)
            {
                string mobile = mobileNumbers[0];
                try
                {
                    string finalUrl = (smsApiUrl ?? "").Replace(
                        "{MOBNO}",
                        Uri.EscapeDataString(mobile)
                    );

                    HttpResponseMessage response = await httpClient.GetAsync(finalUrl);
                    string content = await response.Content.ReadAsStringAsync();

                    if (response.IsSuccessStatusCode && !string.IsNullOrEmpty(content))
                    {
                        content = content.Trim();

                        bool isSuccess =
                            long.TryParse(content, out _) ||   // numeric response (IMPORTANT)
                            content.Contains("SUCCESS", StringComparison.OrdinalIgnoreCase) ||
                            content.Contains("OK", StringComparison.OrdinalIgnoreCase) ||
                            content.Contains("ACCEPTED", StringComparison.OrdinalIgnoreCase);
                        if (isSuccess)
                        {
                            successCount = 1;
                        }
                        else
                        {
                            failureCount = 1;
                        }
                        
                    }
                    else
                    {
                        failureCount = 1;
                    }

                }
                catch
                {
                    failureCount = 1;
                }
            }
            else
            {
                // -----------------------------
                // Batch SMS (1–1000 per request)
                // -----------------------------
                const int batchSize = 1000;

                var batches = mobileNumbers
                .Select((num, index) => new { num, index })
                .GroupBy(x => x.index / batchSize)
                .Select(g => g.Select(x => x.num).ToList())
                .ToList();

                foreach (var batch in batches)
                {
                    string? batchMobiles = string.Join(",", batch);

                    try
                    {
                        string? finalUrl = (smsApiUrl ?? "").Replace(
                             "{MOBNO}",
                             Uri.EscapeDataString(batchMobiles)
                         );

                        HttpResponseMessage response = await httpClient.GetAsync(finalUrl);
                        string content = await response.Content.ReadAsStringAsync();

                        if (response.IsSuccessStatusCode && !string.IsNullOrEmpty(content))
                        {

                            content = content.Trim();

                            bool isSuccess =
                                long.TryParse(content, out _) ||   // numeric response (IMPORTANT)
                                content.Contains("SUCCESS", StringComparison.OrdinalIgnoreCase) ||
                                content.Contains("OK", StringComparison.OrdinalIgnoreCase) ||
                                content.Contains("ACCEPTED", StringComparison.OrdinalIgnoreCase);
                            if (isSuccess)
                            {
                                successCount += batch.Count;
                            }
                            else
                            {
                                failureCount += batch.Count;
                            }

                        }
                        else
                        {
                            failureCount += batch.Count;
                        }
                    }
                    catch (Exception)
                    {
                        failureCount += batch.Count;
                    }
                   
                }
            }

            // -----------------------------
            // Response Summary
            // -----------------------------
            int totalNumbers = mobileNumbers.Count;

            // ---------------------------------------------
            // Maintain SMS History
            // ---------------------------------------------

            string insertQry = $@"INSERT INTO DAILY_SMS_LOG_MASTER (MP_SEAT_ID,DAILY_SMS_TYPE,DAILY_SMS_TOTAL_COUNT,DAILY_SMS_MOBILE_NO_LIST,OTHER_TABLE_MAS_ID,UNIVERSAL_MESSAGE,SMS_API,SMS_BALANCE,SUCCESS_COUNT,FAILED_COUNT)
             VALUES('{pJWT_MP_SEAT_ID}','{dailySmsType}','{totalNumbers}','{mobileNoCsv}','{masId}',N'{pUNIVERSAL_MESSAGE}',N'{smsApiUrl}','{smsBalanceValue}','{successCount}','{failureCount}')";

            _core.ExecNonQuery(insertQry);

            if (pTEMPLATE_NAME == "APPOINTMENT_SMS_API")
            {
                string vQryUpdateStatus = $@"
                     UPDATE MP_APPOINTMENT 
                     SET SMS_STATUS='Y'  
                     WHERE MP_SEAT_ID='{pJWT_MP_SEAT_ID}' 
                     AND APPOINTMENT_STATUS='ACCEPTED' 
                     AND SMS_STATUS IS NULL
                     AND (MOBNO IN ({string.Join(",", mobileNumbers.Select(m => $"'{m}'"))})
                          OR ALTR_MOBNO IN ({string.Join(",", mobileNumbers.Select(m => $"'{m}'"))}))";
                _core.ExecNonQuery(vQryUpdateStatus);

            }


            outObj.ExtraData["SMS_SERVICE_DETAILS"] = new
            {
                TotalNumbers = totalNumbers,
                TotalSent = successCount,
                TotalFailed = failureCount,
                Message = $"SUCCESS: {successCount}, FAILED: {failureCount}, TOTAL: {totalNumbers}"
            };



            return outObj;
        }

        private static string? ResolveValue(
          string? jwtValue,
          Dictionary<string, object> data,
          string key)
        {
            if (!string.IsNullOrWhiteSpace(jwtValue))
                return jwtValue;

            return data.TryGetValue(key, out var val)
                ? Convert.ToString(val)
                : null;
        }

        private static string GetSafeStoragePath(
            string root,
            string relativePath)
        {
            if (string.IsNullOrWhiteSpace(relativePath) ||
                Path.IsPathRooted(relativePath))
            {
                throw new InvalidOperationException(
                    "Invalid storage path.");
            }

            string fullRoot = Path.GetFullPath(root);
            string fullPath = Path.GetFullPath(
                Path.Combine(fullRoot, relativePath));

            string rootPrefix = fullRoot.TrimEnd(
                Path.DirectorySeparatorChar,
                Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;

            if (!fullPath.StartsWith(
                rootPrefix,
                StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    "The requested path is outside the storage directory.");
            }

            return fullPath;
        }

        private static byte[] DecodePngDataUrl(string dataUrl)
        {
            //const string prefix = "data:image/png;base64,";

            //if (!dataUrl.StartsWith(
            //    prefix, StringComparison.OrdinalIgnoreCase))
            //{
            //    throw new FormatException(
            //        "Only PNG data URLs are supported.");
            //}
            //string base64 = dataUrl.Substring(prefix.Length);

            // return Convert.FromBase64String(base64);

            if (string.IsNullOrWhiteSpace(dataUrl))
                throw new FormatException("Image data is empty.");

            int commaIndex = dataUrl.IndexOf(',');

            if (commaIndex < 0)
                throw new FormatException("Invalid image data URL.");

            string header = dataUrl.Substring(0, commaIndex);

            bool isSupported =
                 header.Equals("data:image/png;base64",
                     StringComparison.OrdinalIgnoreCase) ||
                 header.Equals("data:image/jpg;base64",
                     StringComparison.OrdinalIgnoreCase) ||
                 header.Equals("data:image/jpeg;base64",
                     StringComparison.OrdinalIgnoreCase);

            if (!isSupported)
                throw new FormatException(
                    "Only PNG, JPG, and JPEG images are supported.");

            byte[] imageBytes = Convert.FromBase64String(
              dataUrl.Substring(commaIndex + 1));

            using var bitmap = SKBitmap.Decode(imageBytes);

            if (bitmap == null)
                throw new FormatException("Invalid image content.");

            using var image = SKImage.FromBitmap(bitmap);
            using var encoded = image.Encode(SKEncodedImageFormat.Png, 100);

            return encoded.ToArray();

            //using var image =
            //    SixLabors.ImageSharp.Image.Load(imageBytes);

            //using var output = new MemoryStream();

            //image.Save(
            //    output,
            //    new SixLabors.ImageSharp.Formats.Png.PngEncoder());

            //return output.ToArray();


        }

        private static bool IsPng(byte[] bytes)
        {
            byte[] signature =
            {
              0x89, 0x50, 0x4E, 0x47,
              0x0D, 0x0A, 0x1A, 0x0A
            };

            return bytes.Length >= signature.Length &&
                   bytes.Take(signature.Length)
                        .SequenceEqual(signature);
        }

        private static string SqlLiteral(string value)
        {
            return "N'" + value.Replace("'", "''") + "'";
        }


        [AllowAnonymous]
        [HttpPost("MoveRenameImages")] // Cleaner route syntax
        public IActionResult MoveRenameImages([FromBody] object input)
        {
            return Ok(ExecuteWithHandling(() =>
            {
                // 1. Prepare wrapper & raw data
                var (outObj, rawData) = PrepareWrapperAndData<WrapperListData>(input ?? new { });

                // 2. Convert to object dictionary
                var data = ApiHelper.ToObjectDictionary(rawData);
                var filterKeys = ApiHelper.GetFilteredKeys(data);

                // 3. Build SQL parameters
                var (paramList, pStatus, pMsg, _, _) =
                    SqlParamBuilderWithAdvanced.BuildAdvanced(
                        data: data,
                        keys: filterKeys,
                        includeTotalCount: false,
                        includeWhere: false
                    );
                // 4. Execute stored procedure
                DataTable dt = _core.ExecProcDt("ReactMoveRenameImages", paramList.ToArray());

                // 5. Convert to output wrapper
                ApiHelper.SetDataTableListOutput(dt, outObj);

                // 6. Set output message + status
                SetOutput(pStatus, pMsg, outObj);

                if (outObj.StatusCode !=200)
                {
                    return outObj;
                }
                var results = new List<object>();
                foreach (DataRow row in dt.Rows)
                {
                    string oldName = Convert.ToString(
                     row["OLD_IMAGE_NAME"]) ?? "";

                    string oldPath = Convert.ToString(
                        row["OLD_IMAGE_PATH"]) ?? "";

                    string finalOldPath = Path.GetFullPath(
                        Path.Combine(_settings.BasePath, oldPath));

                    string newName = Convert.ToString(
                        row["NEW_IMAGE_NAME"]) ?? "";

                    string newPath = Convert.ToString(
                        row["NEW_IMAGE_PATH"]) ?? "";

                    
                    
                    string finalNewPath = Path.GetFullPath(
                        Path.Combine(_settings.BasePath, newPath));

                    try
                    {
                        string sourceFile = Path.GetFullPath(finalOldPath);
                         

                        string destinationFile = Path.GetFullPath(
                            Path.Combine(finalNewPath, newName));

                        if (!System.IO.File.Exists(sourceFile))
                        {
                            results.Add(new
                            {
                                OLD_IMAGE_NAME = oldName,
                                STATUS = "FAILED",
                                MESSAGE = "Source image not found."
                            });

                            continue;
                        }
                        Directory.CreateDirectory(newPath);

                        if (System.IO.File.Exists(destinationFile))
                        {
                            results.Add(new
                            {
                                OLD_IMAGE_NAME = oldName,
                                STATUS = "FAILED",
                                MESSAGE = "Destination image already exists."
                            });

                            continue;
                        }

                        // Move and rename the image.
                        System.IO.File.Move(sourceFile, destinationFile);

                        results.Add(new
                        {
                            OLD_IMAGE_NAME = oldName,
                            NEW_IMAGE_NAME = newName,
                            OLD_IMAGE_PATH = oldPath,
                            NEW_IMAGE_PATH = newPath,
                            STATUS = "SUCCESS",
                            MESSAGE = "Image moved and renamed successfully."
                        });

                    }
                    catch (Exception ex) {
                        results.Add(new
                        {
                            OLD_IMAGE_NAME = oldName,
                            STATUS = "FAILED",
                            MESSAGE = "Unable to move or rename image."
                        });

                    }
                }

                return outObj;

            }, nameof(MoveRenameImages), out _, skipTokenCheck: true));
        }


    }
}
